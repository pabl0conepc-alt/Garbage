# Schema audit

`garbage_intel.schema_audit` is a self-contained diagnostic module for the
SQLite workspace. It covers G-1166 (migrations can be repeated without
duplicating structures), G-1167 (SQL schema versus API models) and G-1172 (WAL
checkpoint and file size after long sessions).

Nothing in this module writes to an application database or changes runtime
behaviour. All comparisons happen on temporary copies or read-only
connections, and every result is a plain, JSON-serialisable dictionary.

## `audit_schema(database) -> dict`

Builds a fresh reference database with `garbage_intel.db.initialize()` in a
temporary directory, then compares it with the target:

- `expected_tables` / `actual_tables`, `missing_tables`, `unexpected_tables`;
- `expected_indexes` / `actual_indexes`, `missing_indexes`, `unexpected_indexes`;
- `missing_columns`: table name to columns present in the reference but absent
  from the target;
- `reference_missing_tables`: expected tables the current SQL code no longer
  creates;
- `api_model_issues`: API model name to `{table, missing_fields}`, derived from
  the independent `API_MODELS` map of fields the API exposes;
- `consistent`: `True` only when nothing is missing.

FTS5 shadow tables (`search_index_data`, `search_index_idx`, ...) and SQLite
internal names (`sqlite_*`) are ignored. When FTS5 is unavailable in the
running interpreter, `search_index` is removed from the expected tables,
matching the migration's documented behaviour.

Extra tables and indexes are reported but do not make the audit inconsistent:
the schema is additive by design. A missing table, index or column does.

The target is opened with `mode=ro`; a missing path raises `FileNotFoundError`.

```python
from garbage_intel.schema_audit import audit_schema

report = audit_schema("workspace.sqlite3")
if not report["consistent"]:
    print(report["missing_tables"], report["missing_columns"],
          report["api_model_issues"])
```

## `check_idempotent_migrations(database) -> dict`

Copies the target into a temporary database using SQLite's backup API (so WAL
contents are included), then calls `db.initialize()` twice and takes a
structural snapshot before the first run and after each run. Snapshots cover
tables, indexes, triggers (their SQL definitions, not only their names),
column definitions, recorded migrations and seeded registry counts. A
migration that rewrites an index/trigger/table in place is therefore reported
as changed instead of silently passing as idempotent.

- `first_run_differences`: changes from applying migrations to a database that
  had not been initialised (informational);
- `second_run_differences`: changes caused by the second `initialize()` — the
  idempotency signal, expected to be empty;
- `duplicate_migration_descriptions`: duplicate descriptions in
  `schema_migrations`, expected to be `0`;
- `structure_before`, `structure_after_first`, `structure_after_second`: full
  snapshots;
- `tables`, `indexes`, `migration_count`;
- `consistent`: `True` when the second run changed nothing and there are no
  duplicate migration records.

A path that does not exist is treated as a fresh database and is **not**
created. An existing database is never modified.

```python
from garbage_intel.schema_audit import check_idempotent_migrations

result = check_idempotent_migrations("workspace.sqlite3")
assert result["consistent"], result["second_run_differences"]
```

## `wal_report(database) -> dict`

Opens the database, captures page/file metrics, issues one
`PRAGMA wal_checkpoint(PASSIVE)` when the journal mode is `wal`, and returns:

| Key | Meaning |
| --- | --- |
| `journal_mode` | Current `PRAGMA journal_mode` (`wal`, `delete`, ...). |
| `page_size`, `page_count` | SQLite page geometry. |
| `freelist_count` | `PRAGMA freelist_count`, free pages available for reuse. |
| `database_size_bytes` | Size of the main database file (`None` in memory). |
| `wal_size_before_bytes`, `wal_size_after_bytes` | WAL file size around the checkpoint (`0` outside WAL mode). |
| `shm_size_bytes` | Size of the `-shm` file, when present. |
| `checkpoint` | `{mode, performed, busy, log_pages, checkpointed_pages}` or a skipped reason. |

`PASSIVE` never blocks on readers. A WAL file is reused rather than truncated
after a passive checkpoint, so `wal_size_after_bytes` is not expected to drop;
the useful signal for long sessions is `checkpointed_pages` versus `log_pages`
together with bounded `page_count` and `database_size_bytes`.

```python
from garbage_intel.schema_audit import wal_report

report = wal_report("workspace.sqlite3")
print(report["journal_mode"], report["database_size_bytes"],
      report["checkpoint"]["checkpointed_pages"])
```

## Tests

`tests/test_schema_audit.py` covers a freshly initialised database, a legacy
database with missing tables/columns/indexes, read-only guarantees, an
injected migration that adds a column on every run, a long WAL write session,
non-WAL databases and freelist accounting. Run only this module with:

```sh
python -m unittest discover -s tests -p 'test_schema_audit.py' -v
```

## Limitations

- The expected table/index names and `API_MODELS` are curated snapshots of the
  current API surface; when the API adds a model, update `API_MODELS` so the
  consistency check stays meaningful.
- The audit checks structure and exposed fields, not column types or data
  contents (except recording column definitions in migration snapshots).
- A database with a custom schema in addition to the application schema is
  reported under `unexpected_tables` / `unexpected_indexes` without failing
  consistency.
