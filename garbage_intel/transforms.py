"""Transforms: one entity in, connector query, new linked entities out.

A transform is a connector seen from the graph. It declares which entity
types it takes, which result types it can turn into new entities and with
which relationship, and it runs through the same orchestrator as the
multi-source search (gates, cache, rate limits, provenance). Every run is
logged per transform with its parameters, the source outcome, the entities it
created or reused and how long it took, so each entity keeps an enrichment
history.

Person, username and profile entities are never transform inputs: the
platform does not collect data about people automatically.

Findings are canonicalized before comparison, deduplicated by artifact key
inside and across transforms, and recorded with artifact-only provenance
(connector, source, importer family and resulting entity). The number of
candidates and provenance entries is bounded independently of the caller's
parameters. Helpers accept records from the CTI and forensic importers.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from .db import _connection, new_id, record_activity, require_module, utc_now
from .errors import NotFoundError, ValidationError
from .intel import (
    PROMOTABLE_TYPES,
    connectors,
    detect_artifact,
    list_connectors,
    promote_results,
    promotion_value,
    run_query,
)
from .validation import safe_reference

PERSONAL_TYPES = frozenset({"person", "username", "profile"})
MAX_HISTORY = 100
# Hard ceilings independent of the caller's parameters: a run must not turn a
# noisy source into an unbounded number of candidates or provenance records.
MAX_CANDIDATES = 100
MAX_PROVENANCE = 50
MAX_VALUE_CHARS = 300
MAX_REFERENCE_CHARS = 500
# Connector families whose records arrive through the CTI and forensic
# importers. They are tagged in the provenance trail; no extra record fields
# are copied, because imported data can carry personal details.
CTI_TRANSFORMS = frozenset({"misp", "opencti"})
FORENSIC_TRANSFORMS = frozenset({"local-workspace", "local-structure"})
PERSONAL_ARTIFACT_TYPES = frozenset({
    "username", "telegram", "discord-id", "roblox-user", "minecraft",
    "steam", "cpf", "phone", "person", "profile",
})

# Result types each connector can turn into entities. Connectors not listed
# only enrich: their findings stay in the run and the entity's history.
TRANSFORM_OUTPUTS: dict[str, tuple[str, ...]] = {
    "dns-doh": ("dns-a", "dns-aaaa", "dns-cname", "dns-mx", "dns-ns"),
    "cymru-asn": ("asn", "as-name"),
    "rdap": ("nameserver", "organization", "abuse-contact", "cidr"),
    "crtsh": ("ct-name",),
    "wayback": ("archive-capture",),
    "shodan-internetdb": ("hostname",),
    "ripestat": ("origin-asn", "as-holder", "announced-prefix", "abuse-contact"),
    "peeringdb": ("network-operator",),
    "ipinfo": ("network-owner", "hostname"),
    "certspotter": ("subdomain",),
    "virustotal": ("network-owner", "final-url"),
    "shodan": ("hostname",),
    "urlhaus": ("malicious-url",),
    "tls-certificate": ("cert-san",),
    "web-fingerprint": ("http-redirect",),
    "local-workspace": ("lookalike",),
    "github": ("website", "repository", "repo-homepage", "fork-of"),
    "security-txt": ("security-contact-email", "security-contact-url", "security-policy"),
    "typosquat": ("typosquat",),
}

# Relationship recorded from the input entity to each new entity.
RELATIONSHIP_FOR_RESULT: dict[str, str] = {
    "dns-a": "hosted-on",
    "dns-aaaa": "hosted-on",
    "dns-cname": "references",
    "dns-mx": "uses",
    "dns-ns": "uses",
    "nameserver": "uses",
    "asn": "belongs-to",
    "origin-asn": "belongs-to",
    "as-name": "belongs-to",
    "as-holder": "belongs-to",
    "network-owner": "belongs-to",
    "network-operator": "belongs-to",
    "organization": "belongs-to",
    "cidr": "belongs-to",
    "announced-prefix": "belongs-to",
    "abuse-contact": "associated-with",
    "archive-capture": "references",
    "http-redirect": "references",
    "final-url": "references",
    "malicious-url": "related-to",
    "ct-name": "related-to",
    "cert-san": "related-to",
    "subdomain": "related-to",
    "hostname": "related-to",
    "lookalike": "related-to",
    "website": "references",
    "repository": "owns",
    "repo-homepage": "references",
    "fork-of": "derived-from",
    "security-contact-email": "associated-with",
    "security-contact-url": "associated-with",
    "security-policy": "references",
    "typosquat": "related-to",
}

PARAMETERS = (
    {"key": "use_cache", "type": "boolean", "default": True},
    {"key": "promote", "type": "boolean", "default": True},
    {"key": "max_new_entities", "type": "integer", "default": 25, "minimum": 1, "maximum": 50},
)


def entity_artifact(entity: dict[str, Any]) -> dict[str, str]:
    """The artifact a transform queries for this entity."""
    kind = entity["entity_type"]
    if kind in PERSONAL_TYPES:
        raise ValidationError(
            "transforms do not run on people, usernames or profiles"
        )
    raw = (entity.get("identifier") or "").strip()
    if not raw and kind not in {"organization", "file", "image"}:
        raw = (entity.get("name") or "").strip()
    if not raw:
        raise ValidationError("the entity has no identifier a transform can query")
    try:
        detected = detect_artifact(raw)
    except ValidationError as exc:
        raise ValidationError(
            "the entity's identifier is not a domain, IP, CIDR, URL, email, hash, ASN or CVE"
        ) from exc
    expected = {
        "domain": {"domain"},
        "ipv4": {"ipv4"},
        "ipv6": {"ipv6"},
        "email": {"email"},
        "url": {"url"},
        "hash": {"md5", "sha1", "sha256"},
        "file": {"md5", "sha1", "sha256"},
        "image": {"md5", "sha1", "sha256"},
    }.get(kind)
    if expected is not None and detected["type"] not in expected:
        raise ValidationError(
            f"the identifier was read as {detected['type']}, which does not match the entity type {kind}"
        )
    return {"type": detected["type"], "value": normalize_entity_value(kind, detected["value"])}


# ---------------------------------------------------------------------------
# Normalization and provenance helpers shared by the importers and the pivots


def imported_artifact(record: object) -> dict[str, str]:
    """Normalize one artifact from a CTI or forensic importer.

    Importers hand around records shaped as ``{"type": ..., "value": ...}``,
    ``{"entity_type": ..., "identifier"/"name": ...}`` or as an intel finding
    (``{"result_type": ..., "value": ...}``). Only the artifact itself is
    read: other fields can carry names, tags or notes about people and are
    never copied into the graph or the transform log.
    """
    if not isinstance(record, dict):
        raise ValidationError("imported artifact must be an object")
    kind = record.get("type") or record.get("entity_type") or record.get("result_type") or ""
    if not isinstance(kind, str):
        raise ValidationError("imported artifact type must be a string")
    if kind.strip().lower() in PERSONAL_TYPES:
        raise ValidationError("transforms do not run on people, usernames or profiles")
    raw = record.get("value")
    if raw in (None, ""):
        raw = record.get("identifier") or record.get("name") or ""
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("imported artifact has no value")
    value = " ".join(raw.split())
    if kind.strip().lower() == "organization" and not value.lower().startswith("org:"):
        value = f"org:{value}"
    try:
        detected = detect_artifact(value)
    except ValidationError as exc:
        raise ValidationError("imported artifact is not a supported indicator") from exc
    if detected["type"] in PERSONAL_TYPES:
        raise ValidationError("transforms do not run on people, usernames or profiles")
    return {"type": detected["type"], "value": detected["value"]}


def normalize_entity_value(entity_type: str, value: object) -> str:
    """Canonical identifier used to compare entities and record provenance.

    Domains, IPs, URLs, emails, hashes, ASN, CVE and CIDR go through the same
    artifact detection as the importers, so ``EXAMPLE.COM.`` and
    ``example.com`` produce one key. Free-form types keep their text with
    whitespace collapsed. Personal types are always refused.
    """
    if entity_type in PERSONAL_TYPES:
        raise ValidationError("transforms do not run on people, usernames or profiles")
    if not isinstance(value, str):
        raise ValidationError("value must be a string")
    text = " ".join(value.split())[: MAX_VALUE_CHARS * 4]
    if not text:
        raise ValidationError("value must not be empty")
    try:
        return imported_artifact({"type": entity_type, "value": text})["value"]
    except ValidationError:
        return text


def entity_key(entity_type: str, value: str) -> str:
    """Content hash of a normalized artifact, for stable deduplication."""
    try:
        canonical = normalize_entity_value(entity_type, value).casefold()
    except ValidationError:
        canonical = str(value).casefold()
    body = json.dumps([entity_type, canonical], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def origin_of(transform_id: str) -> str:
    """Importer family behind a transform, used in the provenance trail."""
    if transform_id in CTI_TRANSFORMS:
        return "cti"
    if transform_id in FORENSIC_TRANSFORMS or transform_id.startswith("plugin-"):
        return "forensic"
    return "osint"


def transforms_for_artifact(database: str, artifact: object) -> dict[str, Any]:
    """Transforms accepting one artifact from an importer, without creating
    an entity first. Useful for CTI and forensic readers that only produce
    records, not graph nodes."""
    normalized = imported_artifact(artifact)
    with _connection(database) as connection:
        require_module(connection, "transforms")
        estimates = _estimates(connection)
    availability = {item["connector_id"]: item for item in list_connectors(database)["items"]}
    items = [
        _describe(connector, availability.get(connector.connector_id, {}), estimates.get(connector.connector_id))
        for connector in connectors()
        if normalized["type"] in connector.accepts
    ]
    return {
        "artifact": normalized,
        "parameters": list(PARAMETERS),
        "items": items,
        "total": len(items),
    }


def _estimates(connection: Any) -> dict[str, dict[str, int]]:
    """Mean and count of real (uncached) source durations per connector."""
    rows = connection.execute(
        """SELECT connector_id, AVG(elapsed_ms) AS mean_ms, COUNT(*) AS samples
           FROM (SELECT run_id, connector_id, MAX(elapsed_ms) AS elapsed_ms
                 FROM intel_results
                 WHERE cached = 0 AND status IN ('ok', 'empty')
                 GROUP BY run_id, connector_id)
           GROUP BY connector_id"""
    ).fetchall()
    return {
        row["connector_id"]: {"mean_ms": int(row["mean_ms"] or 0), "samples": row["samples"]}
        for row in rows
    }


def outputs_of(transform_id: str) -> list[dict[str, str]]:
    """Result types a transform turns into entities, with entity and
    relationship types: built-in declarations or a plugin's manifest."""
    if transform_id.startswith("plugin-"):
        from .plugins import outputs_for

        return [
            {
                "result_type": item["result_type"],
                "entity_type": item["entity_type"],
                "relationship_type": item["relationship_type"],
            }
            for item in outputs_for(transform_id)
            if item["entity_type"]
        ]
    return [
        {
            "result_type": result_type,
            "entity_type": PROMOTABLE_TYPES.get(result_type, "other"),
            "relationship_type": RELATIONSHIP_FOR_RESULT.get(result_type, "related-to"),
        }
        for result_type in TRANSFORM_OUTPUTS.get(transform_id, ())
    ]


def _describe(connector: Any, availability: dict[str, Any], estimate: dict[str, int] | None) -> dict[str, Any]:
    outputs = outputs_of(connector.connector_id)
    return {
        "transform_id": connector.connector_id,
        "name": connector.name,
        "description": connector.description,
        "kind": "pivot" if outputs else "enrichment",
        "inputs": list(connector.accepts),
        "outputs": outputs,
        "network": connector.network,
        "contacts_target": connector.contacts_target,
        "requires_key": connector.requires_key,
        "availability": availability.get("availability", "ready"),
        "rate_per_minute": connector.rate_per_minute,
        "ttl_seconds": connector.ttl_seconds,
        "estimate_ms": estimate["mean_ms"] if estimate else None,
        "estimate_samples": estimate["samples"] if estimate else 0,
        "source_url": connector.source_url,
    }


def list_transforms(database: str, *, entity_id: str | None = None) -> dict[str, Any]:
    """Every transform, or the ones that accept this entity."""
    from .entities import get_entity

    artifact = None
    reason = ""
    if entity_id:
        entity = get_entity(database, entity_id, include_relations=False)
        try:
            artifact = entity_artifact(entity)
        except ValidationError as exc:
            reason = str(exc)
    with _connection(database) as connection:
        require_module(connection, "transforms")
        estimates = _estimates(connection)
    availability = {item["connector_id"]: item for item in list_connectors(database)["items"]}
    items = [
        _describe(connector, availability.get(connector.connector_id, {}), estimates.get(connector.connector_id))
        for connector in connectors()
        if artifact is None or artifact["type"] in connector.accepts
    ]
    if entity_id and artifact is None:
        items = []
    return {
        "artifact": artifact,
        "unsupported_reason": reason,
        "parameters": list(PARAMETERS),
        "items": items,
        "total": len(items),
    }


def _parameters(raw: object) -> dict[str, Any]:
    if raw in (None, ""):
        raw = {}
    if not isinstance(raw, dict):
        raise ValidationError("parameters must be an object")
    known = {item["key"]: item for item in PARAMETERS}
    unknown = set(raw) - set(known)
    if unknown:
        raise ValidationError(f"unknown transform parameters: {', '.join(sorted(unknown))}")
    values: dict[str, Any] = {}
    for key, spec in known.items():
        value = raw.get(key, spec["default"])
        if spec["type"] == "boolean":
            if not isinstance(value, bool):
                raise ValidationError(f"{key} must be a boolean")
        else:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"{key} must be an integer")
            if not spec["minimum"] <= value <= spec["maximum"]:
                raise ValidationError(f"{key} must be between {spec['minimum']} and {spec['maximum']}")
        values[key] = value
    return values


def _provenance_entry(
    result: dict[str, Any], transform_id: str, entity_type: str, value: str, run_id: str
) -> dict[str, Any]:
    """Artifact-only provenance for one finding.

    The finding's ``data`` is deliberately not copied: CTI and forensic
    importers may carry notes, tags or names of people there. The source
    reference is validated and the value is canonical and length-bounded.
    """
    reference = result.get("source_url") or ""
    try:
        reference = safe_reference(reference, max_length=MAX_REFERENCE_CHARS)
    except ValidationError:
        reference = f"note://garbage/intel-run/{run_id}"
    personal = False
    for candidate in (result.get("value"), value):
        try:
            detected = detect_artifact(candidate)
        except ValidationError:
            continue
        if detected.get("type") in PERSONAL_ARTIFACT_TYPES:
            personal = True
            break
    if personal:
        value = "[personal artifact omitted]"
    return {
        "result_id": result["id"],
        "connector_id": transform_id,
        "result_type": result["result_type"],
        "entity_type": entity_type,
        "value": value[:MAX_VALUE_CHARS],
        "origin": origin_of(transform_id),
        "source": reference,
        "content_hash": entity_key(entity_type, value),
        "outcome": "candidate",
    }


def run_transforms(
    database: str,
    *,
    entity_id: object,
    transform_ids: object,
    investigation_id: object = None,
    parameters: object = None,
) -> dict[str, Any]:
    """Run the selected transforms on one entity and log each of them."""
    from .entities import get_entity

    if not isinstance(entity_id, str) or not entity_id:
        raise ValidationError("entity_id is required")
    if not isinstance(transform_ids, list) or not transform_ids or not all(
        isinstance(item, str) for item in transform_ids
    ):
        raise ValidationError("transforms must be a non-empty list of transform ids")
    if len(set(transform_ids)) > 30:
        raise ValidationError("at most 30 transforms run at once")
    options = _parameters(parameters)
    case_id = investigation_id if isinstance(investigation_id, str) and investigation_id else None
    with _connection(database) as connection:
        require_module(connection, "transforms")
    entity = get_entity(database, entity_id, include_relations=False)
    artifact = entity_artifact(entity)
    registry = {item.connector_id: item for item in connectors()}
    unknown = set(transform_ids) - set(registry)
    if unknown:
        raise ValidationError(f"unknown transforms: {', '.join(sorted(unknown))}")
    selected = sorted(set(transform_ids))
    incompatible = [item for item in selected if artifact["type"] not in registry[item].accepts]
    if incompatible:
        raise ValidationError(
            f"transforms that do not accept {artifact['type']}: {', '.join(incompatible)}"
        )

    started_at = utc_now()
    clock = time.monotonic()
    run = run_query(
        database,
        value=artifact["value"],
        query_type=artifact["type"],
        connector_ids=selected,
        investigation_id=case_id,
        use_cache=options["use_cache"],
    )
    query_ms = int((time.monotonic() - clock) * 1000)
    sources = {item["connector_id"]: item for item in run["sources"]}
    by_connector: dict[str, list[dict[str, Any]]] = {}
    for result in run["results"]:
        by_connector.setdefault(result["connector_id"], []).append(result)

    budget = options["max_new_entities"]
    candidate_budget = MAX_CANDIDATES
    # Keys promoted earlier in this run: a second connector reporting the same
    # artifact adds provenance, not a duplicate relationship.
    promoted: dict[str, dict[str, Any]] = {}
    logs: list[dict[str, Any]] = []
    for transform_id in selected:
        source = sources.get(transform_id, {"status": "unsupported", "cached": False, "error": "", "elapsed_ms": 0, "count": 0})
        events: list[dict[str, Any]] = [
            {"event": "input", "type": artifact["type"], "value": artifact["value"], "at": started_at},
            {
                "event": "source",
                "status": source["status"],
                "cached": source["cached"],
                "count": source["count"],
                "elapsed_ms": source["elapsed_ms"],
                "error": source["error"],
            },
        ]
        outputs = {item["result_type"]: item for item in outputs_of(transform_id)}
        candidates = [
            result
            for result in by_connector.get(transform_id, [])
            if result["result_type"] in outputs and result["value"]
        ]
        entries: list[dict[str, Any]] = []
        duplicates: list[dict[str, Any]] = []
        seen: dict[str, dict[str, Any]] = {}
        for result in candidates:
            output = outputs[result["result_type"]]
            entity_type = output["entity_type"]
            raw = promotion_value(result["result_type"], str(result["value"]))
            try:
                value = normalize_entity_value(entity_type, raw)
            except ValidationError:
                # Invalid identifiers are left for promote_results to skip:
                # rejecting them here would hide the finding in the log.
                value = " ".join(raw.split())[:MAX_VALUE_CHARS]
            key = entity_key(entity_type, value)
            entry = {
                "result": result,
                "entity_type": entity_type,
                "relationship_type": output["relationship_type"],
                "value": value,
                "key": key,
                "provenance": _provenance_entry(result, transform_id, entity_type, value, run["id"]),
            }
            previous = seen.get(key) or promoted.get(key)
            if previous is not None:
                entry["provenance"]["outcome"] = "duplicate"
                entry["provenance"]["entity_id"] = previous.get("entity_id")
                duplicates.append(entry)
                continue
            seen[key] = entry
            entries.append(entry)
        if duplicates:
            events.append(
                {"event": "deduplicated", "kept": len(entries), "duplicates": len(duplicates)}
            )
        if len(entries) > candidate_budget:
            events.append(
                {"event": "candidate-limit", "kept": candidate_budget, "found": len(entries)}
            )
            for entry in entries[candidate_budget:]:
                entry["provenance"]["outcome"] = "candidate-limit"
            entries = entries[:candidate_budget]
        candidate_budget = max(0, candidate_budget - len(entries))

        promotion = {"created_entities": [], "reused_entities": [], "relationships": [], "skipped": []}
        clock = time.monotonic()
        if options["promote"] and entries:
            chosen = entries[:budget]
            if len(entries) > len(chosen):
                events.append({"event": "limit", "kept": len(chosen), "found": len(entries)})
            if chosen:
                promotion = promote_results(
                    database,
                    run["id"],
                    source_entity_id=entity_id,
                    investigation_id=case_id,
                    items=[
                        {
                            "result_id": entry["result"]["id"],
                            "entity_type": entry["entity_type"],
                            "relationship_type": entry["relationship_type"],
                        }
                        for entry in chosen
                    ],
                )
                created_ids = {item["id"] for item in promotion["created_entities"]}
                targets: dict[str, dict[str, Any]] = {}
                for entity in promotion["created_entities"] + promotion["reused_entities"]:
                    targets[entity_key(entity["entity_type"], entity.get("identifier") or entity["name"])] = entity
                count = 0
                for entry in chosen:
                    provenance = entry["provenance"]
                    target = targets.get(entry["key"])
                    if target is None:
                        provenance["outcome"] = "skipped"
                        continue
                    provenance["entity_id"] = target["id"]
                    provenance["outcome"] = "created" if target["id"] in created_ids else "reused"
                    if entry["key"] not in promoted:
                        promoted[entry["key"]] = {
                            "entity_id": target["id"],
                            "entity_type": entry["entity_type"],
                            "value": entry["value"],
                        }
                        count += 1
                for entry in duplicates:
                    target = promoted.get(entry["key"])
                    if target is not None:
                        entry["provenance"]["entity_id"] = target["entity_id"]
                budget -= count
        elif entries:
            events.append({"event": "not-promoted", "count": len(entries)})
        provenance = [entry["provenance"] for entry in entries + duplicates][:MAX_PROVENANCE]
        if options["promote"] and entries:
            events.append(
                {
                    "event": "promoted",
                    "created": len(promotion["created_entities"]),
                    "reused": len(promotion["reused_entities"]),
                    "relationships": len(promotion["relationships"]),
                    "skipped": len(promotion["skipped"]),
                    "provenance": provenance,
                    "provenance_truncated": len(entries) + len(duplicates) > len(provenance),
                }
            )
        duration = source["elapsed_ms"] + int((time.monotonic() - clock) * 1000)
        record = {
            "id": new_id(),
            "transform_id": transform_id,
            "entity_id": entity_id,
            "investigation_id": case_id,
            "intel_run_id": run["id"],
            "status": source["status"],
            "result_count": source["count"],
            "created_count": len(promotion["created_entities"]),
            "reused_count": len(promotion["reused_entities"]),
            "relationship_count": len(promotion["relationships"]),
            "parameters": options,
            "log": events,
            "duration_ms": duration,
            "started_at": started_at,
            "finished_at": utc_now(),
            "created_entities": [
                {"id": item["id"], "entity_type": item["entity_type"], "name": item["name"]}
                for item in promotion["created_entities"]
            ],
            "provenance": provenance,
            "provenance_count": len(entries) + len(duplicates),
        }
        logs.append(record)

    with _connection(database) as connection:
        for record in logs:
            connection.execute(
                """INSERT INTO transform_runs
                   (id, transform_id, entity_id, investigation_id, intel_run_id, status,
                    result_count, created_count, reused_count, relationship_count,
                    parameters_json, log_json, duration_ms, started_at, finished_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record["id"],
                    record["transform_id"],
                    record["entity_id"],
                    record["investigation_id"],
                    record["intel_run_id"],
                    record["status"],
                    record["result_count"],
                    record["created_count"],
                    record["reused_count"],
                    record["relationship_count"],
                    json.dumps(record["parameters"], sort_keys=True),
                    json.dumps(record["log"], sort_keys=True),
                    record["duration_ms"],
                    record["started_at"],
                    record["finished_at"],
                ),
            )
        record_activity(
            connection,
            action="transform",
            target_type="entity",
            target_id=entity_id,
            investigation_id=case_id,
            summary=(
                f"Transforms on {artifact['type']} {artifact['value'][:120]}: "
                f"{len(logs)} run, {sum(item['created_count'] for item in logs)} new entities"
            ),
        )
    return {
        "entity_id": entity_id,
        "artifact": artifact,
        "intel_run_id": run["id"],
        "parameters": options,
        "query_ms": query_ms,
        "items": logs,
        "created_count": sum(item["created_count"] for item in logs),
        "relationship_count": sum(item["relationship_count"] for item in logs),
    }


def entity_history(database: str, entity_id: str, *, limit: int = 50) -> dict[str, Any]:
    """Enrichment history of one entity, newest first."""
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, MAX_HISTORY))
    with _connection(database) as connection:
        require_module(connection, "transforms")
        if connection.execute("SELECT 1 FROM entities WHERE id = ?", (entity_id,)).fetchone() is None:
            raise NotFoundError(f"entity not found: {entity_id}")
        rows = connection.execute(
            """SELECT * FROM transform_runs WHERE entity_id = ?
               ORDER BY started_at DESC, transform_id LIMIT ?""",
            (entity_id, limit),
        ).fetchall()
        total = connection.execute(
            "SELECT COUNT(*) FROM transform_runs WHERE entity_id = ?", (entity_id,)
        ).fetchone()[0]
    items = []
    for row in rows:
        item = dict(row)
        item["parameters"] = json.loads(item.pop("parameters_json") or "{}")
        item["log"] = json.loads(item.pop("log_json") or "[]")
        items.append(item)
    return {"items": items, "total": total}

