"""Local-data deletion audit (catalogue G-1020 and G-1021).

Two related services, both limited to disposable local data:

* ``purge_investigation_caches`` removes only ``intel_cache`` rows that a case
  used and that no other case (or global run) still shares.
* ``deletion_report`` records the hashes of caches, derived analyses and
  intelligence results *before* removing them, then returns a tamper-evident
  report that an independent caller can check with ``verify_deletion_report``.

Evidence originals, evidence custody events, case records and analyst-authored
records (observations, entities, notes, map points, boards) are never touched.
Cache entries are keyed by (connector, query type, query value), not by case,
so they are attributed through that case's ``intel_runs``/``intel_results`` and
shared keys are preserved. Both functions must therefore run *before* the case
is deleted: deleting the case sets ``intel_runs.investigation_id`` to NULL and
loses the attribution.

The report stores hashes and row keys, never raw payloads. Its proof hashes
form a chain and a top-level digest covers every field. With a database passed
to ``verify_deletion_report``, the verifier also confirms that the recorded
rows are gone and that evidence is unchanged while the case still exists. This
is an integrity check of local data, not a signature or an external timestamp.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from .db import _connection, normalize_timestamp, record_activity, utc_now
from .errors import NotFoundError, ValidationError
from .validation import clean_text

SCHEMA = "garbage-deletion-audit/1"
GENESIS = "0" * 64
MAX_KEYS = 500
# A single row beyond the key cap does not justify a second record: it is
# covered by keys_digest in the same bounded record. Larger groups are split.
MAX_KEYS_OVERFLOW = 1
MAX_ARTIFACTS = 10_000
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")

# target -> (artifact type, number of fields in a row key); the table name is
# the target itself. Only these targets may appear in an audit report.
_TARGETS: dict[str, tuple[str, int]] = {
    "intel_cache": ("cache", 3),
    "file_analyses": ("derived", 1),
    "intel_results": ("result", 1),
}
_ORDER = tuple(_TARGETS)

# A cache row belongs to the case only when that case ran the query on that
# connector, and nobody else (including global runs with no case) still uses
# the same key. Bound parameters only.
_CACHE_SQL = """
WITH case_keys AS (
    SELECT DISTINCT r.query_type, r.query_value, res.connector_id
    FROM intel_runs r
    JOIN intel_results res ON res.run_id = r.id
    WHERE r.investigation_id = ?
), other_keys AS (
    SELECT DISTINCT r.query_type, r.query_value, res.connector_id
    FROM intel_runs r
    JOIN intel_results res ON res.run_id = r.id
    WHERE r.investigation_id IS NULL OR r.investigation_id <> ?
)
SELECT c.connector_id, c.query_type, c.query_value, c.payload_json,
       c.fetched_at, c.expires_at
FROM intel_cache c
JOIN case_keys k ON k.query_type = c.query_type
                AND k.query_value = c.query_value
                AND k.connector_id = c.connector_id
LEFT JOIN other_keys o ON o.query_type = c.query_type
                      AND o.query_value = c.query_value
                      AND o.connector_id = c.connector_id
WHERE o.connector_id IS NULL
ORDER BY c.connector_id, c.query_type, c.query_value
"""

_DERIVED_SQL = "SELECT * FROM file_analyses WHERE investigation_id = ? ORDER BY id"
_RESULTS_SQL = """SELECT res.* FROM intel_results res
                 JOIN intel_runs r ON r.id = res.run_id
                 WHERE r.investigation_id = ? ORDER BY res.id"""
_EVIDENCE_SQL = "SELECT id, sha256 FROM evidence WHERE investigation_id = ? ORDER BY id"


@dataclass(frozen=True)
class DeletionRecord:
    """One removed artifact group with its proof of pre-removal content."""

    id: str
    timestamp: str
    target: str
    type: str
    quantity: int
    proof_hash: str
    content_sha256: str = GENESIS
    previous_hash: str = GENESIS
    keys: tuple[tuple[str, ...], ...] = ()
    # Hash of the complete, ordered key list, including keys omitted from the
    # bounded report; always present in reports produced by this version.
    keys_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["keys"] = [list(key) for key in self.keys]
        return data


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rows_hash(rows: list[dict[str, Any]]) -> str:
    """Hash the exact rows as read before deletion; raw content is not stored."""
    return _sha256(_canonical(rows))


def _proof(record: DeletionRecord) -> str:
    fields = {
        key: value
        for key, value in asdict(record).items()
        if key != "proof_hash"
    }
    fields["keys"] = [list(key) for key in record.keys]
    return _sha256(_canonical(fields))


def _make_record(
    target: str,
    rows: list[dict[str, Any]],
    keys: list[tuple[str, ...]],
    timestamp: str,
    previous_hash: str,
) -> DeletionRecord:
    content_hash = _rows_hash(rows)
    artifact_type = _TARGETS[target][0]
    record = DeletionRecord(
        id=_sha256(_canonical([target, content_hash, timestamp, previous_hash]))[:24],
        timestamp=timestamp,
        target=target,
        type=artifact_type,
        quantity=len(rows),
        proof_hash="",
        content_sha256=content_hash,
        previous_hash=previous_hash,
        keys=tuple(tuple(key) for key in keys[:MAX_KEYS]),
        keys_digest=_sha256(_canonical(keys)),
    )
    return replace(record, proof_hash=_proof(record))


def _case_id(value: object) -> str:
    return clean_text(value, "investigation_id", max_length=200, required=True)


def _actor(value: object) -> str:
    return clean_text(value, "actor", max_length=100, required=True)


def _require_case(connection: sqlite3.Connection, investigation_id: str) -> None:
    if connection.execute(
        "SELECT 1 FROM investigations WHERE id = ?", (investigation_id,)
    ).fetchone() is None:
        raise NotFoundError(f"investigation not found: {investigation_id}")


def _cache_rows(
    connection: sqlite3.Connection, investigation_id: str
) -> list[dict[str, Any]]:
    rows = connection.execute(_CACHE_SQL, (investigation_id, investigation_id))
    return [dict(row) for row in rows]


def _id_rows(
    connection: sqlite3.Connection, sql: str, investigation_id: str
) -> list[dict[str, Any]]:
    return [dict(row) for row in connection.execute(sql, (investigation_id,))]


def _keys(rows: list[dict[str, Any]], target: str) -> list[tuple[str, ...]]:
    if target == "intel_cache":
        return [
            (row["connector_id"], row["query_type"], row["query_value"])
            for row in rows
        ]
    return [(row["id"],) for row in rows]


def _delete_rows(
    connection: sqlite3.Connection, target: str, rows: list[dict[str, Any]]
) -> None:
    if not rows:
        return
    if target == "intel_cache":
        connection.executemany(
            """DELETE FROM intel_cache
               WHERE connector_id = ? AND query_type = ? AND query_value = ?""",
            [
                (row["connector_id"], row["query_type"], row["query_value"])
                for row in rows
            ],
        )
    else:
        # The table name comes from _TARGETS, never from caller input.
        connection.executemany(
            f"DELETE FROM {target} WHERE id = ?", [(row["id"],) for row in rows]
        )


def purge_investigation_caches(
    database: str | Path, investigation_id: str, *, actor: object = "analyst"
) -> dict[str, Any]:
    """G-1020: remove only cache entries exclusively linked to one case."""
    case = _case_id(investigation_id)
    who = _actor(actor)
    with _connection(database) as connection:
        _require_case(connection, case)
        cache = _cache_rows(connection, case)
        _delete_rows(connection, "intel_cache", cache)
        record_activity(
            connection,
            action="purge-cache",
            target_type="investigation",
            target_id=case,
            investigation_id=case,
            actor=who,
            summary=f"Removed {len(cache)} case-linked cache entries",
        )
    return {
        "investigation_id": case,
        "removed": len(cache),
        "keys": [list(key) for key in _keys(cache, "intel_cache")],
        "content_sha256": _rows_hash(cache),
        "actor": who,
    }


def deletion_report(
    database: str | Path,
    investigation_id: str,
    *,
    actor: object = "analyst",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """G-1021: hash case-linked local data, remove it and return a proof report."""
    case = _case_id(investigation_id)
    who = _actor(actor)
    moment = normalize_timestamp(timestamp) if timestamp is not None else utc_now()
    with _connection(database) as connection:
        _require_case(connection, case)
        evidence = [dict(row) for row in connection.execute(_EVIDENCE_SQL, (case,))]
        collected: dict[str, list[dict[str, Any]]] = {
            "intel_cache": _cache_rows(connection, case),
            "file_analyses": _id_rows(connection, _DERIVED_SQL, case),
            "intel_results": _id_rows(connection, _RESULTS_SQL, case),
        }
        records: list[DeletionRecord] = []
        previous = GENESIS
        for target in _ORDER:
            rows = collected[target]
            keys = _keys(rows, target)
            # Split large groups into chained records so every removed row key
            # is recorded. A tiny overflow (at most one row) stays in a single
            # bounded record whose keys_digest still covers the complete list.
            step = MAX_KEYS + MAX_KEYS_OVERFLOW
            if len(rows) <= step:
                chunks = [(rows, keys)] if rows else []
            else:
                chunks = [
                    (rows[start:start + MAX_KEYS], keys[start:start + MAX_KEYS])
                    for start in range(0, len(rows), MAX_KEYS)
                ]
            for chunk_rows, chunk_keys in chunks:
                record = _make_record(target, chunk_rows, chunk_keys, moment, previous)
                records.append(record)
                previous = record.proof_hash
            _delete_rows(connection, target, rows)
        record_activity(
            connection,
            action="purge-local-data",
            target_type="investigation",
            target_id=case,
            investigation_id=case,
            actor=who,
            summary="Removed local caches, derived analyses and results "
            f"({sum(len(rows) for rows in collected.values())} rows)",
        )
    summary = {kind: 0 for kind, _ in _TARGETS.values()}
    summary["total"] = 0
    for record in records:
        summary[record.type] += record.quantity
        summary["total"] += record.quantity
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "investigation_id": case,
        "generated_at": moment,
        "actor": who,
        "policy": "evidence and case records preserved; caches, derived analyses and results only",
        "artifacts": [record.to_dict() for record in records],
        "summary": summary,
        "evidence_preserved": {
            "count": len(evidence),
            "sha256": _rows_hash(evidence),
        },
    }
    report["digest"] = _sha256(_canonical(report))
    return report


def verify_deletion_report(
    report: Any, database: str | Path | None = None
) -> bool:
    """Check a report's integrity and, with a database, that rows are gone."""
    try:
        if not isinstance(report, dict) or report.get("schema") != SCHEMA:
            return False
        if not isinstance(report.get("investigation_id"), str) or not report["investigation_id"].strip():
            return False
        if not isinstance(report.get("generated_at"), str):
            return False
        normalize_timestamp(report["generated_at"])
        if not isinstance(report.get("actor"), str) or not report["actor"]:
            return False
        artifacts = report.get("artifacts")
        summary = report.get("summary")
        preserved = report.get("evidence_preserved")
        digest = report.get("digest")
        if not isinstance(artifacts, list) or len(artifacts) > MAX_ARTIFACTS:
            return False
        if not isinstance(summary, dict) or not isinstance(preserved, dict):
            return False
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            return False
        expected_summary = {kind: 0 for kind, _ in _TARGETS.values()}
        expected_summary["total"] = 0
        previous = GENESIS
        for item in artifacts:
            if not isinstance(item, dict) or set(item) != {
                "id", "timestamp", "target", "type", "quantity", "proof_hash",
                "content_sha256", "previous_hash", "keys", "keys_digest",
            }:
                return False
            target = item["target"]
            if target not in _TARGETS or item["type"] != _TARGETS[target][0]:
                return False
            if not isinstance(item["id"], str) or not item["id"]:
                return False
            if not isinstance(item["timestamp"], str):
                return False
            normalize_timestamp(item["timestamp"])
            if type(item["quantity"]) is not int or item["quantity"] < 1:
                return False
            for field in ("proof_hash", "content_sha256", "previous_hash"):
                value = item[field]
                if not isinstance(value, str) or not _HEX64.fullmatch(value):
                    return False
            if item["previous_hash"] != previous:
                return False
            keys = item["keys"]
            if not isinstance(keys, list) or len(keys) > MAX_KEYS or not keys:
                return False
            for key in keys:
                if (
                    not isinstance(key, list)
                    or len(key) != _TARGETS[target][1]
                    or not all(isinstance(part, str) and part for part in key)
                ):
                    return False
            # Every reported row must have a recorded key, or be backed by the
            # digest of the complete key list when the visible keys were
            # truncated to keep the report bounded.
            keys_digest = item["keys_digest"]
            if not isinstance(keys_digest, str) or (
                keys_digest and not _HEX64.fullmatch(keys_digest)
            ):
                return False
            if item["quantity"] != len(keys):
                if (
                    not keys_digest
                    or item["quantity"] < len(keys)
                    or len(keys) != MAX_KEYS
                ):
                    return False
            record = DeletionRecord(
                id=item["id"],
                timestamp=item["timestamp"],
                target=target,
                type=item["type"],
                quantity=item["quantity"],
                proof_hash=item["proof_hash"],
                content_sha256=item["content_sha256"],
                previous_hash=item["previous_hash"],
                keys=tuple(tuple(key) for key in keys),
                keys_digest=keys_digest,
            )
            if record.id != _sha256(
                _canonical([target, record.content_sha256, record.timestamp, previous])
            )[:24] or record.proof_hash != _proof(record):
                return False
            previous = record.proof_hash
            expected_summary[record.type] += record.quantity
            expected_summary["total"] += record.quantity
        if summary != expected_summary:
            return False
        count = preserved.get("count")
        fingerprint = preserved.get("sha256")
        if type(count) is not int or count < 0:
            return False
        if not isinstance(fingerprint, str) or not _HEX64.fullmatch(fingerprint):
            return False
        unsigned = {key: value for key, value in report.items() if key != "digest"}
        if _sha256(_canonical(unsigned)) != digest:
            return False
        if database is not None:
            with _connection(database) as connection:
                for item in artifacts:
                    target = item["target"]
                    for key in item["keys"]:
                        if target == "intel_cache":
                            found = connection.execute(
                                """SELECT 1 FROM intel_cache
                                   WHERE connector_id = ? AND query_type = ?
                                     AND query_value = ?""",
                                key,
                            ).fetchone()
                        else:
                            found = connection.execute(
                                f"SELECT 1 FROM {target} WHERE id = ?", key
                            ).fetchone()
                        if found is not None:
                            return False
                # After the case itself is deleted, its evidence is deleted with
                # it by design; the preservation snapshot applies only while it
                # still exists.
                if connection.execute(
                    "SELECT 1 FROM investigations WHERE id = ?",
                    (report["investigation_id"],),
                ).fetchone() is not None:
                    rows = [
                        dict(row)
                        for row in connection.execute(
                            _EVIDENCE_SQL, (report["investigation_id"],)
                        )
                    ]
                    if len(rows) != count or _rows_hash(rows) != fingerprint:
                        return False
    except (AttributeError, KeyError, TypeError, ValueError, sqlite3.Error, OSError):
        return False
    return True
