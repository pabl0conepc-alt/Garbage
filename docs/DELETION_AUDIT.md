# Deletion audit (G-1020, G-1021)

`garbage_intel/deletion_audit.py` is a standalone service module for the local
data of one investigation. It has no external dependencies and does not change
the database schema or the HTTP/UI layers.

## Policy

Removed:

- `intel_cache` entries exclusively linked to the investigation (G-1020);
- `file_analyses` rows of the investigation (derived copies);
- `intel_results` rows of the investigation's runs (fetched results).

Never removed: evidence originals or stored evidence files, custody events,
investigations, observations, entities, relationships, sources, notes, map
points, boards, AI conversations or the shared connector status. Deleting the
case itself remains a separate operation (`store.delete_investigation`).

Call these functions **before** deleting the investigation: `intel_runs` uses
`ON DELETE SET NULL`, so after the case is gone the cache attribution is lost.
An unknown case raises `NotFoundError`; invalid identifiers and actors raise
`ValidationError`.

## Selective cache purge

```python
from garbage_intel.deletion_audit import purge_investigation_caches

result = purge_investigation_caches(database, investigation_id)
```

`intel_cache` is keyed by `(connector_id, query_type, query_value)`, not by
case. A row is attributed to the case only when that case has an `intel_run`
and a matching `intel_result` for the same connector, query type and query
value. Rows also used by another case, or by a global run with no case, are
preserved. A cache row with no matching result cannot be attributed and is
deliberately left in place. The returned dictionary reports the removed keys,
row count and the SHA-256 of the rows read before deletion. Derived analyses
and results are not touched by this function.

## Verifiable report

```python
from garbage_intel.deletion_audit import deletion_report, verify_deletion_report

report = deletion_report(database, investigation_id, actor="analyst")
assert verify_deletion_report(report)
assert verify_deletion_report(report, database)  # also checks the database
```

`deletion_report` hashes each artifact group **before** deleting it and returns:

- `schema` (`garbage-deletion-audit/1`), `investigation_id`, `generated_at`,
  `actor` and the `policy` statement;
- `artifacts`: `DeletionRecord` values (`id`, `timestamp`, `target`, `type`,
  `quantity`, `proof_hash`, `content_sha256`, `previous_hash`, `keys`);
- `summary`: counts by `cache`, `derived`, `result` and `total`;
- `evidence_preserved`: evidence count and digest at report time;
- `digest`: SHA-256 over every other report field.

`content_sha256` covers the exact SQLite rows as read before removal. Raw
payloads are **not** copied into the report. Each `proof_hash` covers the
record fields and the previous proof hash (a chain), and `digest` covers the
whole report; editing any field invalidates verification. Groups larger than
`MAX_KEYS` (500) are split into several chained records so **every** removed
row key is listed and checked; `quantity` always equals the number of keys in
that record, and verification rejects a mismatch.
`verify_deletion_report(report)` checks schema, types, the allowed targets,
the chain, summary counts and digest. With a `database` argument it also
checks that recorded rows are absent and that evidence is unchanged while the
case still exists (after the case is deleted, its evidence is legitimately
deleted with it, so that part of the check is skipped).

The hash chain and digest prove internal consistency of a report produced by
this module; they are not a digital signature, an external timestamp or proof
about data outside the listed local tables.

Tests: `python3 -m unittest tests.test_deletion_audit -v` (temporary databases
only).
