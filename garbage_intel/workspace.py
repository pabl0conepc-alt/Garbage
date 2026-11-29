"""Workspace-level services: modules, settings, activity, indicators, search."""

from __future__ import annotations

import re
import sqlite3
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__, native
from .db import (
    MODULE_STATES,
    SCHEMA_VERSION,
    SETTING_SCHEMA,
    VERIFICATION_STATUSES,
    _connection,
    _index_source,
    fts5_available,
    module_enabled,
    record_activity,
    setting_int,
    utc_now,
)
from .platform_support import runtime_diagnostics
from .errors import ConflictError, NotFoundError, ValidationError
from .modules.correlation import correlate_indicators
from .modules.indicator_tools import inspect_value, triage_text
from .modules.indicators import extract_indicators
from .modules.lookalikes import find_domain_lookalikes
from .validation import choice, clean_text, search_pattern


INDICATOR_TYPE_LABELS = {
    "ipv4": "IPv4 address",
    "ipv6": "IPv6 address",
    "cidr": "CIDR network",
    "domain": "Domain",
    "url": "URL",
    "email": "Email",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "username": "Username",
}
_CORE_MODULES = {"module-manager", "settings", "investigations"}


def indicator_types() -> list[dict[str, str]]:
    return [
        {"value": key, "label": label}
        for key, label in INDICATOR_TYPE_LABELS.items()
    ]


def list_modules(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        rows = connection.execute(
            """SELECT module_id, name, description, category, version, state,
                      updated_at
               FROM module_registry
               ORDER BY category, name, module_id"""
        ).fetchall()
    items = [
        {
            **dict(row),
            "enabled": row["state"] == "enabled",
            "toggleable": row["state"] != "planned",
            "core": row["module_id"] in _CORE_MODULES,
        }
        for row in rows
    ]
    return {
        "items": items,
        "states": list(MODULE_STATES),
        "enabled": sum(1 for item in items if item["enabled"]),
        "planned": sum(1 for item in items if item["state"] == "planned"),
    }


def set_module_state(database: str, module_id: str, state: object) -> dict[str, Any]:
    target = choice(state, ("enabled", "disabled", "available"), "module state")
    with _connection(database) as connection:
        row = connection.execute(
            "SELECT module_id, name, state FROM module_registry WHERE module_id = ?",
            (module_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"module not found: {module_id}")
        if row["state"] == "planned":
            raise ConflictError(
                "planned modules are not implemented and cannot be enabled"
            )
        if target != "enabled" and module_id in _CORE_MODULES:
            raise ConflictError(
                f"{row['name']} is a core module and cannot be disabled"
            )
        connection.execute(
            "UPDATE module_registry SET state = ?, updated_at = ? WHERE module_id = ?",
            (target, utc_now(), module_id),
        )
        record_activity(
            connection,
            action="module",
            target_type="module",
            target_id=module_id,
            summary=f"Module {row['name']} set to {target}",
        )
        updated = connection.execute(
            """SELECT module_id, name, description, category, version, state,
                      updated_at
               FROM module_registry WHERE module_id = ?""",
            (module_id,),
        ).fetchone()
    return {
        **dict(updated),
        "enabled": updated["state"] == "enabled",
        "toggleable": updated["state"] != "planned",
        "core": module_id in _CORE_MODULES,
    }


def get_settings(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        stored = {
            row["key"]: row["value"]
            for row in connection.execute(
                "SELECT key, value FROM application_settings"
            )
        }
    values = {
        item["key"]: stored.get(item["key"], item["options"][0])
        for item in SETTING_SCHEMA
    }
    schema = []
    for item in SETTING_SCHEMA:
        entry = {key: value for key, value in item.items() if key != "options"}
        if item["type"] == "integer":
            entry["minimum"] = int(item["options"][0])
            entry["maximum"] = int(item["options"][1])
        else:
            entry["options"] = list(item["options"])
        schema.append(entry)
    return {"values": values, "schema": schema}


def _coerce_setting(entry: dict[str, Any], value: object) -> str:
    key = entry["key"]
    if entry["type"] == "boolean":
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, str) and value.strip().lower() in {
            "true",
            "false",
        }:
            return value.strip().lower()
        raise ValidationError(f"{key} must be true or false")
    if entry["type"] == "choice":
        if not isinstance(value, str) or value not in entry["options"]:
            raise ValidationError(
                f"{key} must be one of: {', '.join(entry['options'])}"
            )
        return value
    if entry["type"] == "integer":
        minimum = int(entry["options"][0])
        maximum = int(entry["options"][1])
        try:
            number = int(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"{key} must be an integer") from exc
        if not minimum <= number <= maximum:
            raise ValidationError(f"{key} must be between {minimum} and {maximum}")
        return str(number)
    if entry["type"] == "url":
        if not isinstance(value, str):
            raise ValidationError(f"{key} must be a string")
        value = value.strip()
        if value and (not value.startswith("https://") or len(value) > 500 or any(c.isspace() for c in value)):
            raise ValidationError(f"{key} must be empty or an https:// URL of at most 500 characters")
        return value
    if entry["type"] in ("text", "endpoint"):
        if not isinstance(value, str):
            raise ValidationError(f"{key} must be a string")
        value = value.strip()
        if len(value) > 500 or any(c in value for c in "\r\n\t"):
            raise ValidationError(f"{key} must be a single line of at most 500 characters")
        if entry["type"] == "endpoint" and value:
            from .llm import validate_endpoint

            value = validate_endpoint(value)
        return value
    raise ValidationError(f"unsupported setting type for {key}")


def update_settings(database: str, payload: dict[str, Any]) -> dict[str, Any]:
    schema = {item["key"]: item for item in SETTING_SCHEMA}
    if not isinstance(payload, dict) or not payload:
        raise ValidationError("provide at least one setting")
    unknown = set(payload) - set(schema)
    if unknown:
        raise ValidationError(f"unknown settings: {', '.join(sorted(unknown))}")
    cleaned = {
        key: _coerce_setting(schema[key], value) for key, value in payload.items()
    }
    with _connection(database) as connection:
        for key, value in cleaned.items():
            connection.execute(
                """INSERT INTO application_settings (key, value, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(key) DO UPDATE
                   SET value = excluded.value, updated_at = excluded.updated_at""",
                (key, value, utc_now()),
            )
        record_activity(
            connection,
            action="settings",
            target_type="settings",
            target_id=",".join(sorted(cleaned)),
            summary=f"Settings updated: {', '.join(sorted(cleaned))}",
        )
    return get_settings(database)


def list_activities(
    database: str,
    *,
    investigation_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    limit = max(1, min(200, int(limit)))
    offset = max(0, int(offset))
    clauses: list[str] = []
    parameters: list[Any] = []
    if investigation_id:
        clauses.append("a.investigation_id = ?")
        parameters.append(investigation_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _connection(database) as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM activities a {where}", parameters
        ).fetchone()[0]
        rows = connection.execute(
            f"""SELECT a.id, a.investigation_id, a.actor, a.action,
                       a.target_type, a.target_id, a.summary, a.created_at,
                       i.name AS investigation_name
                FROM activities a
                LEFT JOIN investigations i ON i.id = a.investigation_id
                {where}
                ORDER BY a.created_at DESC, a.id DESC
                LIMIT ? OFFSET ?""",
            [*parameters, limit, offset],
        ).fetchall()
    return {
        "items": [dict(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _indicator_type_for_entity(entity_type: str, identifier: str) -> str | None:
    if entity_type in {"domain", "ipv4", "ipv6", "url", "email", "username"}:
        return entity_type
    if entity_type == "hash":
        return {32: "md5", 40: "sha1", 64: "sha256"}.get(len(identifier))
    return None


def _indicator_index(
    database: str, investigation_id: str | None = None
) -> dict[str, Any]:
    observation_parameters: list[Any] = []
    observation_filter = ""
    if investigation_id:
        observation_filter = "WHERE o.investigation_id = ?"
        observation_parameters.append(investigation_id)
    with _connection(database) as connection:
        observation_rows = connection.execute(
            f"""SELECT o.id, o.investigation_id, i.name AS investigation_name,
                       o.content, o.source_reference, o.collection_basis,
                       o.observed_at, o.recorded_at
                FROM observations o
                JOIN investigations i ON i.id = o.investigation_id
                {observation_filter}
                ORDER BY o.observed_at, o.recorded_at, o.id
                LIMIT 5000""",
            observation_parameters,
        ).fetchall()
        if investigation_id:
            entity_rows = connection.execute(
                """SELECT e.id, e.entity_type, e.name, e.identifier,
                          e.source_reference, e.verification_status, e.created_at
                   FROM entities e
                   JOIN investigation_entities ie ON ie.entity_id = e.id
                   WHERE ie.investigation_id = ?
                     AND e.identifier <> ''
                   ORDER BY e.created_at, e.id""",
                (investigation_id,),
            ).fetchall()
        else:
            entity_rows = connection.execute(
                """SELECT id, entity_type, name, identifier, source_reference,
                          verification_status, created_at
                   FROM entities WHERE identifier <> ''
                   ORDER BY created_at, id
                   LIMIT 5000"""
            ).fetchall()
        evidence_parameters: list[Any] = []
        evidence_filter = ""
        if investigation_id:
            evidence_filter = "WHERE e.investigation_id = ?"
            evidence_parameters.append(investigation_id)
        evidence_rows = connection.execute(
            f"""SELECT e.id, e.investigation_id, e.title, e.source_reference,
                       e.sha256, e.recorded_at, e.integrity_status,
                       i.name AS investigation_name
                FROM evidence e
                LEFT JOIN investigations i ON i.id = e.investigation_id
                {evidence_filter}
                AND e.sha256 <> ''
                ORDER BY e.recorded_at, e.id
                LIMIT 5000"""
            if investigation_id
            else """SELECT e.id, e.investigation_id, e.title, e.source_reference,
                           e.sha256, e.recorded_at, e.integrity_status,
                           i.name AS investigation_name
                    FROM evidence e
                    LEFT JOIN investigations i ON i.id = e.investigation_id
                    WHERE e.sha256 <> ''
                    ORDER BY e.recorded_at, e.id
                    LIMIT 5000""",
            evidence_parameters,
        ).fetchall()
        assessments = {
            (row["indicator_type"], row["value"]): dict(row)
            for row in connection.execute(
                """SELECT indicator_type, value, verification_status, note,
                          updated_at FROM indicator_assessments"""
            )
        }
        indicator_engine = module_enabled(connection, "indicator-engine")

    findings = (
        extract_indicators(dict(row) for row in observation_rows)
        if indicator_engine
        else []
    )
    correlations = correlate_indicators(findings) if indicator_engine else []
    observation_meta = {row["id"]: row for row in observation_rows}
    case_name = None
    if investigation_id:
        with _connection(database) as connection:
            case_row = connection.execute(
                "SELECT name FROM investigations WHERE id = ?", (investigation_id,)
            ).fetchone()
            case_name = case_row["name"] if case_row else None
    index: dict[tuple[str, str], dict[str, Any]] = {}

    def add_origin(kind: str, value: str, origin: dict[str, Any]) -> None:
        key = (kind, value)
        item = index.setdefault(
            key,
            {
                "type": kind,
                "value": value,
                "origins": [],
                "investigations": {},
                "verification_status": "not-verified",
                "assessment_note": "",
            },
        )
        timestamp = str(origin.get("observed_at") or origin.get("recorded_at") or "")
        item["origins"].append(
            {
                "origin_type": origin["origin_type"],
                "origin_id": origin["origin_id"],
                "investigation_id": origin.get("investigation_id"),
                "investigation_name": origin.get("investigation_name"),
                "label": origin.get("label", ""),
                "source_reference": origin.get("source_reference", ""),
                "timestamp": timestamp,
                "verification_status": origin.get("verification_status", "not-verified"),
            }
        )
        if origin.get("investigation_id") and origin.get("investigation_name"):
            item["investigations"][origin["investigation_id"]] = origin[
                "investigation_name"
            ]
        if timestamp:
            if not item.get("first_seen") or timestamp < item["first_seen"]:
                item["first_seen"] = timestamp
            if not item.get("last_seen") or timestamp > item["last_seen"]:
                item["last_seen"] = timestamp

    for finding in findings:
        meta = observation_meta.get(finding["source_observation_id"])
        add_origin(
            finding["type"],
            finding["value"],
            {
                "origin_type": "observation",
                "origin_id": finding["source_observation_id"],
                "investigation_id": meta["investigation_id"] if meta else None,
                "investigation_name": meta["investigation_name"] if meta else None,
                "label": "Observation",
                "source_reference": finding["source_reference"],
                "observed_at": finding["observed_at"],
                "recorded_at": finding["recorded_at"],
            },
        )

    for entity in entity_rows:
        kind = _indicator_type_for_entity(
            entity["entity_type"], entity["identifier"]
        )
        if kind is None:
            continue
        add_origin(
            kind,
            entity["identifier"],
            {
                "origin_type": "entity",
                "origin_id": entity["id"],
                "investigation_id": investigation_id,
                "investigation_name": case_name,
                "label": entity["name"],
                "source_reference": entity["source_reference"],
                "recorded_at": entity["created_at"],
                "verification_status": entity["verification_status"],
            },
        )

    for record in evidence_rows:
        status = (
            "verified"
            if record["integrity_status"] == "verified"
            else "disputed"
            if record["integrity_status"] in {"mismatch", "missing"}
            else "not-verified"
        )
        add_origin(
            "sha256",
            record["sha256"],
            {
                "origin_type": "evidence",
                "origin_id": record["id"],
                "investigation_id": record["investigation_id"],
                "investigation_name": record["investigation_name"],
                "label": record["title"],
                "source_reference": record["source_reference"],
                "recorded_at": record["recorded_at"],
                "verification_status": status,
            },
        )

    items = []
    for item in index.values():
        item["origins"].sort(
            key=lambda origin: (
                origin.get("timestamp") or "",
                origin["origin_type"],
                origin["origin_id"],
            )
        )
        item["origin_count"] = len(item["origins"])
        item["origins"] = item["origins"][:50]
        item["investigations"] = [
            {"id": key, "name": value}
            for key, value in sorted(
                item["investigations"].items(), key=lambda pair: pair[1]
            )
        ]
        assessment = assessments.get((item["type"], item["value"]))
        if assessment:
            item["verification_status"] = assessment["verification_status"]
            item["assessment_note"] = assessment["note"]
        items.append(item)
    items.sort(key=lambda item: (item["type"], item["value"]))
    counts = Counter(item["type"] for item in items)
    return {
        "items": items,
        "total": len(items),
        "counts": dict(counts),
        "extraction_count": len(findings),
        "correlation_count": len(correlations),
        "correlations": correlations[:200],
        "correlations_truncated": len(correlations) > 200,
        "truncated": len(observation_rows) >= 5000,
        "indicator_engine": indicator_engine,
    }


def unified_indicators(
    database: str,
    *,
    investigation_id: str | None = None,
    indicator_type: str | None = None,
    search: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    limit = max(1, min(1000, int(limit)))
    index = _indicator_index(database, investigation_id)
    items = index["items"]
    if indicator_type:
        if indicator_type not in INDICATOR_TYPE_LABELS:
            raise ValidationError(
                f"indicator type must be one of: {', '.join(INDICATOR_TYPE_LABELS)}"
            )
        items = [item for item in items if item["type"] == indicator_type]
    query = search.strip().casefold()
    if query:
        items = [
            item
            for item in items
            if query in item["value"].casefold() or query in item["type"].casefold()
        ]
    total = len(items)
    return {
        **index,
        "items": items[:limit],
        "total": total,
        "limit": limit,
        "types": indicator_types(),
    }


def inspect_local_indicator(
    database: str,
    *,
    value: object,
    investigation_id: str | None = None,
) -> dict[str, Any]:
    """Inspect one value and compare it with local, exact-value records."""
    clean_value = clean_text(value, "indicator value", max_length=2000, required=True)
    inspection = inspect_value(clean_value)
    kind = inspection["kind"]
    canonical = inspection["canonical"]
    index = _indicator_index(database, investigation_id)
    matched = next(
        (
            item
            for item in index["items"]
            if item["type"] == kind and item["value"] == canonical
        ),
        None,
    )
    if matched is not None:
        matched = {**matched, "origins": matched["origins"][:20]}

    entities: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    file_analyses: list[dict[str, Any]] = []
    cooccurring: list[dict[str, Any]] = []
    if canonical:
        with _connection(database) as connection:
            if kind in {"domain", "ipv4", "ipv6", "url", "email", "username"}:
                entity_rows = connection.execute(
                    """SELECT id, entity_type, name, identifier, confidence,
                              verification_status, updated_at
                       FROM entities
                       WHERE lower(identifier) = lower(?)
                       ORDER BY updated_at DESC LIMIT 20""",
                    (canonical,),
                ).fetchall()
                entities = [dict(row) for row in entity_rows]
            if kind in {"md5", "sha1", "sha256"}:
                evidence_rows = connection.execute(
                    """SELECT e.id, e.investigation_id, e.title, e.evidence_type,
                              e.sha256, e.integrity_status, e.recorded_at,
                              i.name AS investigation_name
                       FROM evidence e
                       LEFT JOIN investigations i ON i.id = e.investigation_id
                       WHERE lower(e.sha256) = lower(?)
                       ORDER BY e.recorded_at DESC LIMIT 20""",
                    (canonical,),
                ).fetchall()
                evidence = [dict(row) for row in evidence_rows]
            analysis_rows = connection.execute(
                """SELECT id, investigation_id, file_name, format, sha256, created_at
                   FROM file_analyses
                   WHERE lower(sha256) = lower(?)
                   ORDER BY created_at DESC LIMIT 20""",
                (canonical,),
            ).fetchall()
            file_analyses = [dict(row) for row in analysis_rows]

            if matched is not None:
                observation_ids = [
                    origin["origin_id"]
                    for origin in matched["origins"]
                    if origin["origin_type"] == "observation"
                ]
                if observation_ids:
                    placeholders = ",".join("?" for _ in observation_ids)
                    observation_rows = connection.execute(
                        f"""SELECT id, content, source_reference, collection_basis,
                                  observed_at, recorded_at
                           FROM observations WHERE id IN ({placeholders})
                           LIMIT 50""",
                        observation_ids,
                    ).fetchall()
                    related: dict[tuple[str, str], int] = {}
                    for row in observation_rows:
                        for finding in extract_indicators(
                            [dict(row)], deduplicate=False
                        ):
                            key = (finding["type"], finding["value"])
                            if key == (kind, canonical):
                                continue
                            related[key] = related.get(key, 0) + 1
                    cooccurring = [
                        {"type": kind_value[0], "value": kind_value[1], "count": count}
                        for kind_value, count in sorted(
                            related.items(),
                            key=lambda item: (-item[1], item[0]),
                        )[:8]
                    ]

    lookalikes = {"engine": "none", "items": [], "scanned": 0}
    if kind == "domain":
        candidates = [
            item["value"]
            for item in index["items"]
            if item["type"] == "domain"
        ]
        candidates.extend(
            row["identifier"] for row in entities if row.get("identifier")
        )
        lookalikes = find_domain_lookalikes(canonical, candidates)

    return {
        **inspection,
        "local": {
            "indicator": matched,
            "entities": entities,
            "evidence": evidence,
            "file_analyses": file_analyses,
            "cooccurring": cooccurring,
            "lookalikes": lookalikes,
        },
        "match_count": (
            (1 if matched else 0)
            + len(entities)
            + len(evidence)
            + len(file_analyses)
        ),
        "scope": {
            "investigation_id": investigation_id,
            "indicator_index_total": index["total"],
        },
    }


def triage_indicators(database: str, *, text: object) -> dict[str, Any]:
    """Run the non-persistent text triage tool and expose engine state."""
    with _connection(database) as connection:
        enabled = module_enabled(connection, "indicator-engine")
    if not enabled:
        raise ConflictError("indicator engine is disabled in the module registry")
    return triage_text(text)


def case_coverage(database: str, investigation_id: str) -> dict[str, Any]:
    """Return factual completeness checks for one case, not a risk score."""
    from .store import build_report

    report = build_report(database, investigation_id)
    observations = report["observations"]
    entities = report["entities"]
    evidence = report["evidence"]
    sources = report["sources"]
    relationships = report["relationships"]
    index = _indicator_index(database, investigation_id)

    checks: list[dict[str, Any]] = []

    def add(
        key: str,
        label: str,
        status: str,
        count: int,
        detail: str,
        tab: str,
    ) -> None:
        checks.append(
            {
                "key": key,
                "label": label,
                "status": status,
                "count": count,
                "detail": detail,
                "tab": tab,
            }
        )

    missing_sources = sum(1 for item in observations if not item["source_reference"])
    add(
        "observation-sources",
        "Observations with provenance",
        "attention" if missing_sources else "ok",
        missing_sources,
        (
            f"{missing_sources} observation(s) have no source reference."
            if missing_sources
            else "Every observation carries a source reference."
        ),
        "overview",
    )

    add(
        "entity-links",
        "Linked entities",
        "attention" if not entities else "ok",
        len(entities),
        (
            "Link at least one entity so the case can use the shared registry."
            if not entities
            else f"{len(entities)} entity record(s) linked."
        ),
        "entities",
    )

    unverified_files = sum(
        1 for item in evidence if item.get("integrity_status") != "verified"
    )
    add(
        "evidence-integrity",
        "Evidence integrity",
        "attention" if not evidence or unverified_files else "ok",
        unverified_files if evidence else 0,
        (
            "No evidence is attached to this case."
            if not evidence
            else f"{unverified_files} evidence record(s) are not verified."
            if unverified_files
            else "All stored evidence has a verified digest."
        ),
        "evidence",
    )

    add(
        "source-records",
        "Linked sources",
        "attention" if not sources else "ok",
        len(sources),
        (
            "Register or link a source record for the material used."
            if not sources
            else f"{len(sources)} source record(s) linked."
        ),
        "sources",
    )

    add(
        "relationships",
        "Relationship coverage",
        "info" if not relationships else "ok",
        len(relationships),
        (
            "No entity relationship is recorded yet."
            if not relationships
            else f"{len(relationships)} relationship(s) recorded."
        ),
        "relationships",
    )

    add(
        "indicators",
        "Indicator extraction",
        "info" if not index["total"] else "ok",
        index["total"],
        (
            "No indicator was extracted from the current records."
            if not index["total"]
            else f"{index['total']} unique indicator(s) extracted."
        ),
        "indicators",
    )

    unassessed = sum(
        1 for item in index["items"] if item["verification_status"] == "not-verified"
    )
    add(
        "assessments",
        "Indicator assessments",
        "info" if unassessed else "ok",
        unassessed,
        (
            f"{unassessed} indicator(s) still have no analyst assessment."
            if unassessed
            else "Every extracted indicator has an assessment."
        ),
        "indicators",
    )

    disputed = sum(
        1
        for item in index["items"]
        if item["verification_status"] in {"disputed", "false-positive"}
    )
    add(
        "disputed",
        "Disputed indicators",
        "attention" if disputed else "ok",
        disputed,
        (
            f"{disputed} indicator(s) are disputed or marked false-positive."
            if disputed
            else "No indicator is disputed or marked false-positive."
        ),
        "indicators",
    )

    add(
        "correlations",
        "Cross-source corroboration",
        "info" if not index["correlation_count"] else "ok",
        index["correlation_count"],
        (
            "No exact value appears in more than one observation yet."
            if not index["correlation_count"]
            else f"{index['correlation_count']} value(s) appear in multiple observations."
        ),
        "indicators",
    )

    summary = Counter(check["status"] for check in checks)
    return {
        "investigation_id": investigation_id,
        "checks": checks,
        "summary": {
            "attention": summary["attention"],
            "info": summary["info"],
            "ok": summary["ok"],
            "total": len(checks),
        },
        "disclaimer": (
            "Coverage checks facts present in the case. They do not measure "
            "analytical quality, risk or guilt, and absence of attention items "
            "does not prove completeness."
        ),
    }


def set_indicator_assessment(
    database: str,
    *,
    indicator_type: object,
    value: object,
    verification_status: object,
    note: object = "",
) -> dict[str, Any]:
    kind = choice(indicator_type, tuple(INDICATOR_TYPE_LABELS), "indicator type")
    clean_value = clean_text(value, "indicator value", max_length=2000, required=True)
    status = choice(
        verification_status, VERIFICATION_STATUSES, "verification status"
    )
    clean_note = clean_text(note, "assessment note", max_length=2000)
    with _connection(database) as connection:
        if status == "not-verified" and not clean_note:
            connection.execute(
                """DELETE FROM indicator_assessments
                   WHERE indicator_type = ? AND value = ?""",
                (kind, clean_value),
            )
        else:
            connection.execute(
                """INSERT INTO indicator_assessments
                   (indicator_type, value, verification_status, note, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(indicator_type, value) DO UPDATE
                   SET verification_status = excluded.verification_status,
                       note = excluded.note,
                       updated_at = excluded.updated_at""",
                (kind, clean_value, status, clean_note, utc_now()),
            )
        record_activity(
            connection,
            action="assessment",
            target_type="indicator",
            target_id=f"{kind}:{clean_value}"[:200],
            summary=f"Indicator assessment set to {status}",
        )
    return {
        "indicator_type": kind,
        "value": clean_value,
        "verification_status": status,
        "note": clean_note,
    }


def system_info(database: str) -> dict[str, Any]:
    path = Path(database)
    table_names = (
        "investigations",
        "observations",
        "entities",
        "relationships",
        "evidence",
        "sources",
        "boards",
        "activities",
    )
    with _connection(database) as connection:
        migrations = [
            dict(row)
            for row in connection.execute(
                """SELECT version, description, applied_at
                   FROM schema_migrations ORDER BY version"""
            )
        ]
        counts = {
            name: connection.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
            for name in table_names
        }
        modules = [
            {"module_id": row["module_id"], "state": row["state"]}
            for row in connection.execute(
                "SELECT module_id, state FROM module_registry ORDER BY module_id"
            )
        ]
    return {
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "database": {
            "name": path.name,
            "file_backed": str(database) != ":memory:",
            "size_bytes": path.stat().st_size if path.is_file() else 0,
        },
        "runtime": runtime_diagnostics(),
        "native": native.native_status(),
        "migrations": migrations,
        "counts": counts,
        "modules": modules,
        "integrations": [
            {
                "module_id": "cisa-kev",
                "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "mode": "explicit manual refresh",
            },
            {
                "module_id": "nvd-connector",
                "source_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                "mode": "explicit multi-source query",
            },
        ],
    }


def overview(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        investigation_counts = {
            row["status"]: row["count"]
            for row in connection.execute(
                """SELECT status, COUNT(*) AS count
                   FROM investigations GROUP BY status"""
            )
        }
        totals = {
            "investigations": sum(investigation_counts.values()),
            "entities": connection.execute(
                "SELECT COUNT(*) FROM entities"
            ).fetchone()[0],
            "evidence": connection.execute(
                "SELECT COUNT(*) FROM evidence"
            ).fetchone()[0],
            "sources": connection.execute(
                "SELECT COUNT(*) FROM sources"
            ).fetchone()[0],
            "observations": connection.execute(
                "SELECT COUNT(*) FROM observations"
            ).fetchone()[0],
            "relationships": connection.execute(
                "SELECT COUNT(*) FROM relationships"
            ).fetchone()[0],
            "boards": connection.execute("SELECT COUNT(*) FROM boards").fetchone()[0],
        }
        collection_basis = {
            row["collection_basis"]: row["count"]
            for row in connection.execute(
                """SELECT collection_basis, COUNT(*) AS count
                   FROM observations GROUP BY collection_basis"""
            )
        }
        recent_investigations = [
            dict(row)
            for row in connection.execute(
                """SELECT i.id, i.name, i.status, i.created_at, i.updated_at,
                          (SELECT COUNT(*) FROM observations o
                           WHERE o.investigation_id = i.id) AS observation_count,
                          (SELECT COUNT(*) FROM evidence e
                           WHERE e.investigation_id = i.id) AS evidence_count,
                          (SELECT COUNT(*) FROM investigation_entities ie
                           WHERE ie.investigation_id = i.id) AS entity_count
                   FROM investigations i
                   ORDER BY i.updated_at DESC, i.created_at DESC
                   LIMIT 6"""
            )
        ]
        module_summary = {
            row["state"]: row["count"]
            for row in connection.execute(
                "SELECT state, COUNT(*) AS count FROM module_registry GROUP BY state"
            )
        }
    recent_activity = list_activities(database, limit=12)["items"]
    index = _indicator_index(database)
    return {
        "totals": {
            **totals,
            "open": investigation_counts.get("open", 0),
            "closed": investigation_counts.get("closed", 0),
            "cancelled": investigation_counts.get("cancelled", 0),
            "unique_indicators": index["total"],
            "correlations": index["correlation_count"],
            "indicator_origins": index["extraction_count"],
        },
        "collection_basis": collection_basis,
        "indicator_mix": index["counts"],
        "indicator_engine": index["indicator_engine"],
        "recent_investigations": recent_investigations,
        "recent_activity": recent_activity,
        "modules": module_summary,
    }


def global_search(database: str, query: str, limit: int | None = None) -> dict[str, Any]:
    """Search cases, records and indicators with FTS5 or a LIKE fallback.

    The response shape is stable across engines: ``engine`` is ``"fts5"`` or
    ``"like"``, ``best`` holds cross-group highlights (empty on the fallback),
    and ``groups`` always includes the indicator group. Items carry the same
    routing keys so callers do not need to know which engine answered.
    """
    with _connection(database) as connection:
        if not module_enabled(connection, "global-search"):
            raise ConflictError("global search is disabled in the module registry")
        default_limit = setting_int(connection, "search.result_limit", 6, 1, 20)
    clean_query = clean_text(query, "query", max_length=200)
    result_limit = max(1, min(20, limit if limit is not None else default_limit))
    if len(clean_query) < 2:
        return {
            "query": clean_query,
            "engine": "like",
            "best": [],
            "groups": [],
            "total": 0,
            "limit": result_limit,
            "message": "Enter at least two characters to search.",
        }

    ranked = _ranked_search(database, clean_query, result_limit)
    indicators = _indicator_group(database, clean_query, result_limit)
    if ranked is not None:
        groups = [*ranked["groups"], indicators]
        return {
            "query": clean_query,
            "engine": "fts5",
            "best": ranked["best"],
            "groups": groups,
            "total": sum(group["total"] for group in groups),
            "limit": result_limit,
        }
    groups = [*_like_search(database, clean_query, result_limit), indicators]
    return {
        "query": clean_query,
        "engine": "like",
        "best": [],
        "groups": groups,
        "total": sum(group["total"] for group in groups),
        "limit": result_limit,
    }


# --- Query parsing ---------------------------------------------------------
#
# User input is never passed to FTS5 as raw syntax. Quoted spans, bare words,
# operators and parentheses are separated first; terms are quoted again before
# they reach MATCH. Operators are opt-in and only recognised as bare tokens, so
# a phrase such as "OR" stays a literal search term.

MAX_QUERY_TERMS = 12
MAX_QUERY_DEPTH = 3
MAX_BEST = 8
SEARCH_MARK_START = "\x02"
SEARCH_MARK_END = "\x03"
_FTS_OPERATORS = frozenset({"AND", "OR", "NOT"})
_TOKEN_RE = re.compile(r'"([^"]*)"|([^\s"]+)')
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_WORD_RE = re.compile(r"\w", re.UNICODE)

SEARCH_GROUPS = (
    ("investigations", "Investigations"),
    ("entities", "Entities"),
    ("sources", "Sources"),
    ("evidence", "Evidence"),
    ("observations", "Observations"),
    ("files", "File analyses"),
)

# Canonical description of the FTS rows. It mirrors db.SEARCH_SOURCES with the
# version 14 addition of investigation objectives, so a repair never regresses
# a migrated index. No table or column is created or altered here.
SEARCH_INDEX_SOURCES = (
    ("investigations", "investigations", "{r}name", "{r}description || ' ' || {r}objective"),
    ("entities", "entities", "{r}name", "{r}identifier || ' ' || {r}entity_type || ' ' || {r}description"),
    ("sources", "sources", "{r}title", "{r}reference || ' ' || {r}category || ' ' || {r}description"),
    ("evidence", "evidence", "{r}title", "{r}description || ' ' || {r}original_name || ' ' || {r}sha256 || ' ' || {r}evidence_type"),
    ("observations", "observations", "{r}title", "{r}content"),
    ("files", "file_analyses", "{r}file_name", "{r}format || ' ' || {r}sha256 || ' ' || {r}media_type"),
)


def _query_tokens(text: object) -> list[tuple[str, str]]:
    """Split a query into ``(kind, value)`` tokens.

    Kinds are ``term``, ``operator``, ``(`` and ``)``. Unbalanced parentheses
    are dropped rather than interpreted, numbers of terms and nesting are
    bounded, and quotes around an operator keep it literal.
    """
    if not isinstance(text, str):
        return []
    raw = _CONTROL_RE.sub(" ", text)
    tokens: list[tuple[str, str]] = []
    terms = 0
    depth = 0
    for match in _TOKEN_RE.finditer(raw):
        quoted, bare = match.group(1), match.group(2)
        if quoted is not None:
            pieces: list[tuple[str, str]] = [("term", quoted)]
        else:
            # Only parentheses at the edges of a bare run are grouping tokens.
            # Runs such as NEAR(b) or foo@example.org stay a single term.
            opening = len(bare) - len(bare.lstrip("("))
            # A closing parenthesis at top level belongs to the term (NEAR(b)),
            # not to a group.
            closing = 0 if opening == 0 and depth == 0 else len(bare) - len(bare.rstrip(")"))
            middle = bare[opening : len(bare) - closing if closing else len(bare)]
            pieces = [("(", "(")] * opening
            if middle:
                upper = middle.upper()
                if upper in _FTS_OPERATORS:
                    pieces.append(("operator", upper))
                else:
                    pieces.append(("term", middle))
            pieces.extend([(")", ")")] * closing)
        for kind, piece in pieces:
            if kind == "(":
                if depth < MAX_QUERY_DEPTH:
                    depth += 1
                    tokens.append(("(", piece))
                continue
            if kind == ")":
                if depth > 0:
                    depth -= 1
                    tokens.append((")", piece))
                continue
            if kind == "operator":
                tokens.append(("operator", piece))
                continue
            value = piece.replace('"', " ").strip()
            if terms >= MAX_QUERY_TERMS or not _WORD_RE.search(value):
                continue
            terms += 1
            tokens.append(("term", value))
    return tokens


def _query_terms(text: object) -> list[str]:
    """Literal search terms only, used by the LIKE fallback and indicators."""
    return [value for kind, value in _query_tokens(text) if kind == "term"]


def _escape_term(value: str) -> str:
    return value.replace('"', " ")


def _literal_expression(tokens: list[tuple[str, str]]) -> str:
    """Always-valid MATCH expression used when operator parsing is unsafe."""
    quoted = [
        f'"{_escape_term(value)}"' for kind, value in tokens if kind == "term"
    ]
    if not quoted:
        return ""
    quoted[-1] += "*"
    return " ".join(quoted)


def _normalise_expression_tokens(tokens: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Keep only operator positions FTS5 can parse; demote the rest to terms."""
    normal: list[tuple[str, str]] = []
    for kind, value in tokens:
        if kind != "operator":
            normal.append((kind, value))
            continue
        previous = normal[-1] if normal else None
        if value == "NOT":
            if previous is not None and previous[0] == "operator" and previous[1] == "AND":
                normal.pop()
                if normal and normal[-1][0] in {"term", ")"}:
                    normal.append(("operator", "NOT"))
                else:
                    normal.append(("term", value))
            elif previous is not None and previous[0] in {"term", ")"}:
                normal.append(("operator", "NOT"))
            else:
                normal.append(("term", value))
        elif previous is None or previous[0] in {"operator", "("}:
            normal.append(("term", value))
        else:
            normal.append((kind, value))
    return normal


def _build_expression(tokens: list[tuple[str, str]]) -> str:
    normal = _normalise_expression_tokens(tokens)
    if not normal or normal[-1][0] in {"operator", "("}:
        return _literal_expression(normal)
    term_total = sum(1 for kind, _ in normal if kind == "term")
    term_index = 0
    parts: list[str] = []
    previous: tuple[str, str] | None = None
    for kind, value in normal:
        needs_and = False
        if previous is not None:
            if kind == "(" and previous[0] in {"term", ")"}:
                needs_and = True
            elif previous[0] == ")" and kind in {"term", "("}:
                needs_and = True
        if needs_and:
            parts.append("AND")
        if kind == "term":
            term_index += 1
            piece = f'"{_escape_term(value)}"'
            if term_index == term_total:
                piece += "*"
        else:
            piece = value
        parts.append(piece)
        previous = (kind, value)
    expression = ""
    for part in parts:
        if not expression or part == ")" or expression.endswith("("):
            expression += part
        else:
            expression += " " + part
    return expression


def _fts_expression_valid(expression: str) -> bool:
    """Compile-check an expression against a scratch FTS5 table."""
    if not expression:
        return False
    probe = sqlite3.connect(":memory:")
    try:
        probe.execute("CREATE VIRTUAL TABLE probe USING fts5(x)")
        probe.execute("INSERT INTO probe (x) VALUES ('alpha beta gamma')")
        # count() forces evaluation: MATCH syntax errors surface at runtime.
        probe.execute("SELECT count(*) FROM probe WHERE probe MATCH ?", (expression,))
        return True
    except sqlite3.Error:
        return False
    finally:
        probe.close()


def fts_query(text: str) -> str:
    """Build a safe FTS5 MATCH expression from a user query.

    Words are quoted phrases (punctuation stays inside the phrase), the final
    term is prefix-matched, bare ``AND``/``OR``/``NOT`` and balanced parentheses
    are honoured, and input that would be invalid FTS5 syntax falls back to a
    fully literal expression. At most twelve terms are used.
    """
    tokens = _query_tokens(text)
    if not tokens:
        return ""
    expression = _build_expression(tokens)
    if not _fts_expression_valid(expression):
        expression = _literal_expression(tokens)
    return expression


# --- Accent-insensitive highlighting for the LIKE fallback -----------------

def _fold_text(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(
        char for char in decomposed if not unicodedata.combining(char)
    ).casefold()


def _fold_offsets(text: str) -> tuple[str, list[int]]:
    folded: list[str] = []
    offsets: list[int] = []
    for index, char in enumerate(text):
        piece = _fold_text(char)
        folded.append(piece)
        offsets.extend([index] * len(piece))
    return "".join(folded), offsets


def _marked_text(text: str, terms: list[str]) -> str:
    """Wrap literal, accent-insensitive matches in search markers."""
    if not text or not terms:
        return text
    folded, offsets = _fold_offsets(text)
    spans: list[list[int]] = []
    for term in terms:
        needle = _fold_text(term)
        if not needle:
            continue
        start = 0
        while True:
            found = folded.find(needle, start)
            if found < 0:
                break
            spans.append([offsets[found], offsets[found + len(needle) - 1] + 1])
            start = found + max(1, len(needle))
    if not spans:
        return text
    spans.sort()
    merged = [spans[0]]
    for start, end in spans[1:]:
        if start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    pieces: list[str] = []
    cursor = 0
    for start, end in merged:
        pieces.extend(
            [text[cursor:start], SEARCH_MARK_START, text[start:end], SEARCH_MARK_END]
        )
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def _snippet_text(text: str, terms: list[str], width: int = 160) -> str:
    """Short excerpt centred on the first match, with marked terms."""
    if not text or not terms:
        return ""
    folded, offsets = _fold_offsets(text)
    positions = []
    for term in terms:
        needle = _fold_text(term)
        found = folded.find(needle) if needle else -1
        if found >= 0:
            positions.append(offsets[found])
    if not positions:
        return ""
    centre = min(positions)
    start = max(0, centre - width // 4)
    end = min(len(text), start + width)
    if end - start < width and start > 0:
        start = max(0, end - width)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return prefix + _marked_text(text[start:end], terms) + suffix


# --- LIKE fallback ----------------------------------------------------------

_LIKE_SOURCES = (
    {
        "key": "investigations",
        "label": "Investigations",
        "from": "investigations",
        "columns": ("name", "description", "objective"),
        "select": "id, name AS title, description || ' ' || objective AS body, status",
        "order": "updated_at DESC, name",
    },
    {
        "key": "entities",
        "label": "Entities",
        "from": "entities",
        "columns": ("name", "identifier", "entity_type", "description"),
        "select": "id, name AS title, identifier || ' ' || entity_type || ' ' || description AS body, entity_type, identifier",
        "order": "updated_at DESC, name",
    },
    {
        "key": "sources",
        "label": "Sources",
        "from": "sources",
        "columns": ("title", "reference", "category", "description"),
        "select": "id, title, reference || ' ' || category || ' ' || description AS body, category",
        "order": "updated_at DESC, title",
    },
    {
        "key": "evidence",
        "label": "Evidence",
        "from": "evidence",
        "columns": ("title", "description", "original_name", "sha256", "evidence_type"),
        "select": "id, title, description || ' ' || original_name || ' ' || sha256 AS body, investigation_id, evidence_type",
        "order": "recorded_at DESC",
    },
    {
        "key": "observations",
        "label": "Observations",
        "from": "observations o JOIN investigations i ON i.id = o.investigation_id",
        "columns": ("o.title", "o.content"),
        "select": "o.id, o.title, o.content AS body, o.investigation_id, i.name AS investigation_name",
        "order": "o.observed_at DESC",
    },
    {
        "key": "files",
        "label": "File analyses",
        "from": "file_analyses",
        "columns": ("file_name", "format", "sha256", "media_type"),
        "select": "id, file_name AS title, format || ' ' || sha256 || ' ' || media_type AS body, format, investigation_id",
        "order": "created_at DESC",
    },
)


def _like_clause(columns: tuple[str, ...], terms: list[str]) -> tuple[str, list[str]]:
    parts: list[str] = []
    parameters: list[str] = []
    for term in terms:
        pattern = search_pattern(term)
        alternatives = [f"{column} LIKE ? ESCAPE '\\'" for column in columns]
        parts.append("(" + " OR ".join(alternatives) + ")")
        parameters.extend([pattern] * len(columns))
    return " AND ".join(parts), parameters


def _like_item(kind: str, row: sqlite3.Row, terms: list[str]) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": row["id"],
        "kind": kind,
        "title": row["title"],
        "title_marked": _marked_text(row["title"], terms),
        "snippet": _snippet_text(row["body"] or "", terms),
        "score": 0.0,
    }
    if kind == "investigations":
        item.update(view="investigations", investigation_id=row["id"], status=row["status"],
                    subtitle=f"Investigation · {row['status']}")
    elif kind == "entities":
        identifier = row["identifier"] or ""
        item.update(view="entities", entity_id=row["id"], entity_type=row["entity_type"],
                    identifier=identifier,
                    subtitle=row["entity_type"] + (f" · {identifier}" if identifier else ""))
    elif kind == "sources":
        item.update(view="sources", source_id=row["id"], category=row["category"],
                    subtitle=f"Source · {row['category']}")
    elif kind == "evidence":
        item.update(view="evidence", investigation_id=row["investigation_id"],
                    evidence_id=row["id"], evidence_type=row["evidence_type"],
                    subtitle=f"Evidence · {row['evidence_type']}")
    elif kind == "observations":
        item.update(view="investigations", investigation_id=row["investigation_id"],
                    investigation_name=row["investigation_name"],
                    subtitle=f"Observation · {row['investigation_name']}")
    else:
        item.update(view="files", file_analysis_id=row["id"],
                    investigation_id=row["investigation_id"], format=row["format"],
                    subtitle=f"File analysis · {row['format']}")
    return item


def _like_search(database: str, query: str, limit: int) -> list[dict[str, Any]]:
    """Tokenised LIKE search used when FTS5 is unavailable or broken."""
    terms = _query_terms(query)
    if not terms:
        return [
            {"key": source["key"], "label": source["label"], "total": 0, "items": []}
            for source in _LIKE_SOURCES
        ]
    groups: list[dict[str, Any]] = []
    with _connection(database) as connection:
        for source in _LIKE_SOURCES:
            clause, parameters = _like_clause(source["columns"], terms)
            where = f"WHERE {clause}" if clause else ""
            total = connection.execute(
                f"SELECT COUNT(*) FROM {source['from']} {where}", parameters
            ).fetchone()[0]
            rows = connection.execute(
                f"""SELECT {source['select']} FROM {source['from']} {where}
                    ORDER BY {source['order']} LIMIT ?""",
                [*parameters, limit],
            ).fetchall()
            groups.append(
                {
                    "key": source["key"],
                    "label": source["label"],
                    "total": total,
                    "items": [_like_item(source["key"], row, terms) for row in rows],
                }
            )
    return groups


def _indicator_group(database: str, query: str, limit: int) -> dict[str, Any]:
    """Indicators matched with the same literal terms as the other groups."""
    terms = _query_terms(query)
    if terms:
        folded = [_fold_text(term) for term in terms]
        available = unified_indicators(database, limit=1000)["items"]
        matched = [
            item
            for item in available
            if all(
                any(
                    needle in _fold_text(field)
                    for field in (item["value"], item["type"])
                )
                for needle in folded
            )
        ]
        total, items = len(matched), matched[:limit]
    else:
        # No literal term means there is nothing to match; do not leak the
        # whole indicator index for an operator-only or punctuation query.
        total, items = 0, []
    return {
        "key": "indicators",
        "label": "Indicators",
        "total": total,
        "items": [
            {
                "id": f"{item['type']}:{item['value']}",
                "kind": "indicators",
                "title": item["value"],
                "subtitle": f"Indicator · {INDICATOR_TYPE_LABELS[item['type']]}"
                f" · {item['origin_count']} origin(s)",
                "view": "indicators",
                "indicator_type": item["type"],
                "origin_count": item["origin_count"],
            }
            for item in items
        ],
    }


# --- FTS index health -------------------------------------------------------

def _index_status(connection: sqlite3.Connection) -> dict[str, Any]:
    present = (
        connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name = 'search_index'"
        ).fetchone()
        is not None
    )
    available = present or fts5_available(connection)
    status: dict[str, Any] = {
        "available": available,
        "present": present,
        "sources": [],
    }
    if not present:
        return status
    existing = {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
        )
    }
    for kind, table, _title, _body in SEARCH_INDEX_SOURCES:
        expected = [
            f"search_{table}_{suffix}" for suffix in ("insert", "update", "delete")
        ]
        missing = [name for name in expected if name not in existing]
        indexed = connection.execute(
            "SELECT COUNT(*) FROM search_index WHERE kind = ?", (kind,)
        ).fetchone()[0]
        rows = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        status["sources"].append(
            {
                "kind": kind,
                "table": table,
                "missing_triggers": missing,
                "indexed": indexed,
                "records": rows,
                "in_sync": not missing and indexed == rows,
            }
        )
    return status


def _repair_index(connection: sqlite3.Connection, *, force: bool = False) -> list[str]:
    status = _index_status(connection)
    if not status["present"]:
        return []
    repaired: list[str] = []
    by_kind = {entry[0]: entry for entry in SEARCH_INDEX_SOURCES}
    for source in status["sources"]:
        if not force and source["in_sync"]:
            continue
        _index_source(connection, *by_kind[source["kind"]])
        repaired.append(source["kind"])
    return repaired


def search_index_status(database: str) -> dict[str, Any]:
    """Report FTS5 support, index presence and per-kind trigger/row health."""
    with _connection(database) as connection:
        status = _index_status(connection)
    status["in_sync"] = all(
        source["in_sync"] for source in status["sources"]
    ) if status["present"] else False
    return status


def sync_search_index(database: str, *, force: bool = False) -> dict[str, Any]:
    """Recreate missing triggers and reindex drifted kinds in place.

    Only the existing FTS5 virtual table and its triggers are touched; no
    schema migration, table or column is added. ``force`` also rebuilds kinds
    whose row counts and triggers look healthy, for example after stale text
    was written directly into the index. The report lists repaired kinds and
    the resulting status.
    """
    with _connection(database) as connection:
        repaired = _repair_index(connection, force=force)
        status = _index_status(connection)
    status["repaired"] = repaired
    status["in_sync"] = all(
        source["in_sync"] for source in status["sources"]
    ) if status["present"] else False
    return status


# --- Ranked FTS search ------------------------------------------------------

def _describe_hits(connection: sqlite3.Connection, kind: str, hits: list[sqlite3.Row]) -> list[dict[str, Any]]:
    ids = [hit["ref_id"] for hit in hits]
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    queries = {
        "investigations": f"SELECT id, name AS title, status FROM investigations WHERE id IN ({marks})",
        "entities": f"SELECT id, name AS title, entity_type, identifier FROM entities WHERE id IN ({marks})",
        "sources": f"SELECT id, title, category FROM sources WHERE id IN ({marks})",
        "evidence": f"SELECT id, title, evidence_type, investigation_id FROM evidence WHERE id IN ({marks})",
        "observations": f"""SELECT o.id, o.title, o.investigation_id, i.name AS investigation_name
                             FROM observations o JOIN investigations i ON i.id = o.investigation_id
                             WHERE o.id IN ({marks})""",
        "files": f"SELECT id, file_name AS title, format, investigation_id FROM file_analyses WHERE id IN ({marks})",
    }
    rows = {row["id"]: dict(row) for row in connection.execute(queries[kind], ids)}
    items: list[dict[str, Any]] = []
    for hit in hits:
        row = rows.get(hit["ref_id"])
        if row is None:
            continue
        snippet = hit["snippet"]
        if SEARCH_MARK_START not in snippet and SEARCH_MARK_START in hit["title_marked"]:
            snippet = hit["title_marked"]
        item = {
            "id": row["id"],
            "kind": kind,
            "title": row["title"],
            "title_marked": hit["title_marked"],
            "snippet": snippet,
            "score": max(0.0, round(-float(hit["score"]), 3)),
        }
        if kind == "investigations":
            item.update(view="investigations", investigation_id=row["id"], status=row["status"], subtitle=f"Investigation · {row['status']}")
        elif kind == "entities":
            item.update(view="entities", entity_id=row["id"], entity_type=row["entity_type"], identifier=row["identifier"],
                        subtitle=row["entity_type"] + (f" · {row['identifier']}" if row["identifier"] else ""))
        elif kind == "sources":
            item.update(view="sources", source_id=row["id"], category=row["category"], subtitle=f"Source · {row['category']}")
        elif kind == "evidence":
            item.update(view="evidence", investigation_id=row["investigation_id"], evidence_id=row["id"],
                        evidence_type=row["evidence_type"], subtitle=f"Evidence · {row['evidence_type']}")
        elif kind == "observations":
            item.update(view="investigations", investigation_id=row["investigation_id"],
                        investigation_name=row["investigation_name"], subtitle=f"Observation · {row['investigation_name']}")
        else:
            item.update(view="files", file_analysis_id=row["id"], investigation_id=row["investigation_id"],
                        format=row["format"], subtitle=f"File analysis · {row['format']}")
        items.append(item)
    return items


def _ranked_search(database: str, query: str, limit: int) -> dict[str, Any] | None:
    """BM25-ranked search over the FTS5 index; None when it cannot be used."""
    match = fts_query(query)
    if not match:
        return None
    select = """SELECT kind, ref_id,
                        highlight(search_index, 2, char(2), char(3)) AS title_marked,
                        snippet(search_index, 3, char(2), char(3), '…', 12) AS snippet,
                        bm25(search_index, 0.0, 0.0, 8.0, 1.0) AS score
                 FROM search_index WHERE search_index MATCH ?"""
    try:
        with _connection(database) as connection:
            if connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'search_index'"
            ).fetchone() is None:
                return None
            _repair_index(connection)
            counts = {
                row["kind"]: row["total"]
                for row in connection.execute(
                    """SELECT kind, COUNT(*) AS total FROM search_index
                       WHERE search_index MATCH ? GROUP BY kind""",
                    (match,),
                )
            }
            groups: list[dict[str, Any]] = []
            for kind, label in SEARCH_GROUPS:
                try:
                    hits = connection.execute(
                        f"{select} AND kind = ? ORDER BY score, kind, ref_id LIMIT ?",
                        (match, kind, limit),
                    ).fetchall()
                except sqlite3.OperationalError:
                    hits = []
                groups.append(
                    {
                        "key": kind,
                        "label": label,
                        "total": counts.get(kind, 0),
                        "items": _describe_hits(connection, kind, hits),
                    }
                )
            best_hits = connection.execute(
                f"{select} ORDER BY score, kind, ref_id LIMIT ?", (match, MAX_BEST * 2)
            ).fetchall()
            best: list[dict[str, Any]] = []
            seen: set[tuple[str, str]] = set()
            for hit in best_hits:
                key = (hit["kind"], hit["ref_id"])
                if key in seen:
                    continue
                seen.add(key)
                described = _describe_hits(connection, hit["kind"], [hit])
                if not described:
                    continue
                best.extend(described)
                if len(best) >= MAX_BEST:
                    break
    except sqlite3.OperationalError:
        return None
    return {"groups": groups, "best": best}
