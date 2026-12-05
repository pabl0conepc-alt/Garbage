# Stage 01 — agent 02 classification (slice 02/40)

19 distinct capabilities. All are local/offline analysis on operator-supplied
data; none violates the security policy (no people search, no third-party
exploitation, no credential collection). No `rejected` or `needs_research`
assignments: the reference tools (Autopsy parsers, pgAudit, actionlint/zizmor)
are inspiration only — the repo implements its own standard-library readers and
never invokes those tools.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Artefatos Windows — gerar relatório Prefetch/Amcache/LNK | 26893-26973 | planned | no match after searching `garbage_intel/reporting.py`, `garbage_intel/report_sections.py`, `garbage_intel/windows_forensics.py` for artifact report generation; parser dicts only at `garbage_intel/windows_forensics.py:589-598,1476-1490` | Backlog proposal at `docs/implementation/BACKLOG_CLUSTERS.json:2373-2495`; generic case reports (`reporting.py`) do not consume Windows artifacts. |
| 2 | Artefatos Windows — indexar Prefetch/Amcache/LNK | 26974-27054 | planned | no match after searching `garbage_intel/db.py` (FTS5 `search_index`), `garbage_intel/store.py`, `garbage_intel/windows_forensics.py` for indexing of artifact parse output | FTS5 indexes case records only; artifact parse results are never inserted into an index. |
| 3 | Artefatos Windows — inventariar Prefetch/Amcache/LNK | 26245-26325 | partial | `garbage_intel/windows_forensics.py:507` (`parse_prefetch`), `:630` (`compare_prefetch_inventory`), `:899` (`parse_amcache`), `:1477` (`parse_lnk`); `docs/W3_03A.md:19-21,75-96,123`; `tests/test_w3_03a.py:88,179,216`; API `garbage_intel/api.py:541` | Working inventory-shaped output on synthetic fixtures, but Prefetch reads wrong header offsets and fabricates paths/references (`docs/W4_AUDIT_02.md:30`, severity alta); LNK tracker MachineID offset wrong (`:32`). Pure Python, no Autopsy dependency. |
| 4 | Artefatos Windows — validar Prefetch/Amcache/LNK | 26326-26406 | partial | `garbage_intel/windows_forensics.py:516-524` (`MAM\x04`, version), `:527-554` (bounds/offset checks), `:1463-1466` (LNK extra-data blocks), `ArtifactFormatError` at `:66`; `docs/W3_03A.md:8-18` | Structural validation exists but is unreliable: the audited wrong offsets are treated as authoritative and produce fabricated "validated" references (`docs/W4_AUDIT_02.md:30`); LNK block validation also wrong (`:32`). Missing-value policy (notes, no guesses) is documented at `windows_forensics.py:10-19`. |
| 5 | Artefatos Windows — verificar integridade Prefetch/Amcache/LNK | 27136-27216 | planned | no artifact-specific integrity check after searching `garbage_intel/windows_forensics.py`, `garbage_intel/evidence.py:300` (`verify_evidence`, generic uploaded-file SHA-256), `garbage_intel/schema_audit.py` | Generic evidence SHA-256 verification covers any uploaded file; no hash/checksum of Prefetch/Amcache/LNK artifacts or their parsed fields. |
| 6 | Auditoria de banco — acompanhar schema e grants | 57187-57267 | planned | no match: `garbage_intel/schema_audit.py:763` (`wal_report`) is one-shot; `garbage_intel/monitoring.py` schedules intel queries only (README:32) | No continuous schema/grants tracking; no grants model; SQLite-only workspace, no pgAudit/PostgreSQL. |
| 7 | Auditoria de banco — classificar schema e grants | 56701-56781 | planned | no match after searching `garbage_intel/schema_audit.py`, `garbage_intel/db.py` for schema/grants classification | Tables and indexes are enumerated (`schema_audit.py:22-126`) but never classified; no grants data. |
| 8 | Auditoria de banco — comparar schema e grants | 56539-56619 | partial | `garbage_intel/schema_audit.py:534-596` (`_snapshot`), `:599-641` (`_differences`), `:717-760` (`check_idempotent_migrations`); `docs/SCHEMA_AUDIT.md:46-76`; `tests/test_schema_audit.py` | Compares SQLite schema snapshots (tables/indexes/triggers/columns/migrations/registry counts). No grants, no pgAudit, no cross-database grants comparison. Representative for #10. |
| 9 | Auditoria de banco — correlacionar schema e grants | 56620-56700 | planned | no match after searching `garbage_intel/schema_audit.py`, `garbage_intel/db.py` for schema↔grants correlation | Grants are not modeled anywhere in the schema-audit code; nothing to correlate. |
| 10 | Auditoria de banco — detectar alterações schema e grants | 56782-56862 | partial | same code as #8: `garbage_intel/schema_audit.py:599-641,717-760`; `docs/SCHEMA_AUDIT.md:56-61` | duplicate-of #8 ("comparar schema e grants"): both are the same snapshot-diff behavior (`_differences` reports added/removed/changed objects). Grants alterations not covered. |
| 11 | Auditoria de banco — explicar schema e grants | 56863-56943 | planned | no match after searching `garbage_intel/schema_audit.py`, `garbage_intel/api.py` for an explanation feature | Audit returns raw lists of missing/changed objects; no explain/interpretation layer. |
| 12 | Auditoria de banco — exportar schema e grants | 56944-57024 | planned | `garbage_intel/schema_audit.py:589-596,746-760` returns JSON-serializable dicts; no export function or file write; `docs/SCHEMA_AUDIT.md:8-10` | Only in-memory snapshots exist; no CSV/JSON-Lines/SQLite/STIX export of schema/grants audits. |
| 13 | Auditoria de banco — gerar relatório schema e grants | 57025-57105 | planned | no match after searching `garbage_intel/reporting.py`, `garbage_intel/report_sections.py`, `garbage_intel/schema_audit.py` | No report builder consumes schema-audit results. |
| 14 | Auditoria de banco — indexar schema e grants | 57106-57186 | planned | no match after searching `garbage_intel/schema_audit.py`, `garbage_intel/db.py` (`search_index` FTS5) for schema/grants indexing | FTS5 covers case records, not schema/grants audit output. |
| 15 | Auditoria de banco — inventariar schema e grants | 56377-56457 | partial | `garbage_intel/schema_audit.py:22-126` (EXPECTED_TABLES/INDEXES), `:131-482` (API_MODELS), `:644-714` (`audit_schema`); `docs/SCHEMA_AUDIT.md:12-35`; `tests/test_schema_audit.py` | Inventories SQLite tables, indexes, columns and API-exposed fields; no grants inventory and no PostgreSQL/pgAudit support. |
| 16 | Auditoria de banco — validar schema e grants | 56458-56538 | partial | `garbage_intel/schema_audit.py:669-699` (`missing_*`, `api_model_issues`, `consistent`), `:717-760` (idempotency); `docs/SCHEMA_AUDIT.md:25,64-66` | Validates structure against curated expectations and API models; no grants validation, not pgAudit; expected names are a manual snapshot (doc limitation at `SCHEMA_AUDIT.md:118-123`). |
| 17 | Auditoria de banco — verificar integridade schema e grants | 57268-57348 | planned | no schema/grants integrity verification in `garbage_intel/schema_audit.py`; generic `PRAGMA integrity_check` at `garbage_intel/resilience_checks.py:591,677` and `garbage_intel/local_app_artifacts.py:1276` checks DB pages only | No checksum/hash of schema or grants definitions; grants data absent. |
| 18 | CI/CD — acompanhar workflows e pipelines | 19279-19359 | planned | no match: `garbage_intel/supply_chain.py:2076-2350` and `garbage_intel/iac_code_audit.py:1678-1730` are one-shot offline analyzers; `garbage_intel/monitoring.py` tracks intel queries (README:32) | No tracking of workflow/pipeline state across runs; actionlint/zizmor are never executed (inspiration only, `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:18508`). |
| 19 | CI/CD — classificar workflows e pipelines | 18793-18873 | partial | `garbage_intel/supply_chain.py:2145-2170` (`list_action_refs`/`find_mutable_action_refs`: pinned/mutable/local/missing-ref), `:2188+` (`analyze_workflow_permissions`), `:2295` (`catalog_ci_workflows`); `garbage_intel/iac_code_audit.py:1678-1730` (findings by severity); `docs/W3_14B.md:33-35`, `docs/W3_15B.md:37`; `tests/test_w3_14b.py:40,61`, `tests/test_w3_15b.py:359` | Classifies workflow attributes (action refs, permission scopes, findings), not whole workflows/pipelines; no actionlint/zizmor execution and no build/job-run classification. |

## Gaps

- **#1 gerar relatório (Windows):** parser dictionaries exist but no artifact report builder — need a dedicated report generator over `parse_prefetch`/`parse_amcache`/`parse_lnk` output.
- **#2 indexar (Windows):** no insertion of artifact parse results into FTS5 `search_index`; need an indexer and a query path.
- **#3 inventariar (Windows):** high-severity Prefetch offset bug fabricates paths/references (`docs/W4_AUDIT_02.md:30`); LNK tracker MachineID offset bug (`:32`); both need fixes plus realistic (non self-consistent) fixtures before status can be `existing`.
- **#4 validar (Windows):** validation reads the same wrong offsets, so it can "validate" fabricated data; needs version-aware documented offsets and validation of each entry's signature/size.
- **#5 verificar integridade (Windows):** no artifact-level integrity verification; only generic `verify_evidence` SHA-256 for uploaded files (`evidence.py:300`).
- **#6 acompanhar (banco):** no continuous tracking of schema/grants; one-shot `wal_report` only; no grants model.
- **#7 classificar (banco):** enumeration without classification; no grants data.
- **#8/#10 comparar / detectar alterações (banco):** schema-only snapshot diff; no grants comparison; #10 is a duplicate of #8 (same `_differences` behavior).
- **#9 correlacionar (banco):** no schema↔grants correlation — grants are not modeled at all.
- **#11 explicar (banco):** no interpretation layer over audit findings.
- **#12 exportar (banco):** snapshots are in-memory dicts only; no file/format export.
- **#13 gerar relatório (banco):** no report generator for schema-audit results.
- **#14 indexar (banco):** schema/grants audit output not indexed.
- **#15 inventariar (banco):** inventory covers SQLite schema/API fields only; no grants and no PostgreSQL/pgAudit support.
- **#16 validar (banco):** validation limited to curated table/index/field expectations; no grants validation; expectation map is manual and can drift.
- **#17 verificar integridade (banco):** no checksum/hash of schema or grants definitions; `PRAGMA integrity_check` elsewhere covers DB pages, not these objects.
- **#18 acompanhar (CI/CD):** no monitoring of workflows/pipelines over time; external linters not invoked.
- **#19 classificar (CI/CD):** only attribute-level classification (refs, permissions, finding severity); no whole-workflow/pipeline classification and no actionlint/zizmor integration.

Status counts: `partial` 7 (#3, #4, #8, #10, #15, #16, #19); `planned` 12
(#1, #2, #5, #6, #7, #9, #11, #12, #13, #14, #17, #18); `existing` 0;
`rejected` 0; `needs_research` 0.
