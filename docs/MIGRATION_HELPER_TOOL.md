# Migration helper tool

`tools/migration_helper.py` is a stdlib-only CLI for inspecting and backing up
the SQLite workspace migrations. It is a thin, read-first wrapper around
`garbage_intel.schema_audit` and the migration list in `garbage_intel.db`.
It never changes an application database: `check` and `plan` only read it (the
idempotency check runs on a temporary copy), and `backup` writes a new file
using SQLite's backup API.

```sh
python3 tools/migration_helper.py check   --database case.sqlite3
python3 tools/migration_helper.py plan    --database case.sqlite3
python3 tools/migration_helper.py backup  --database case.sqlite3 --output backup.sqlite3
python3 tools/migration_helper.py verify  --backup backup.sqlite3 --expect <sha256>
```

Every command prints one JSON document to stdout. Errors print JSON to stderr.
Exit codes are `0` for success, `1` for an audit/verification finding and `2`
for bad input or a refused destructive action.

## `check --database PATH`

Runs both audits from `garbage_intel.schema_audit` on the target:

- `schema`: full `audit_schema()` report — missing/unexpected tables, indexes,
  columns, API model fields and the `consistent` flag;
- `idempotency`: full `check_idempotent_migrations()` report — differences
  after the first and second `initialize()` on an isolated copy, duplicate
  migration descriptions and the `consistent` flag.

The top-level `ok`, `consistent` and `idempotent` flags summarise the result.
Exit code is `0` only when both audits are consistent; otherwise `1`. If a
legacy schema cannot be migrated on the isolated copy, the idempotency field
carries an `error` string and counts as a finding rather than aborting the
command. The target is opened read-only and its bytes are unchanged.

## `plan --database PATH`

Lists migrations that have not been recorded in the target's
`schema_migrations` table. Application migrations are identified by
**description** (not version), because two development lines once used the
same version numbers; the report follows that rule.

| Key | Meaning |
| --- | --- |
| `defined` / `defined_count` | Migrations known to the current `db.MIGRATIONS`. |
| `applied` / `applied_count` | Records found in the database (`version`, `description`). |
| `pending` / `pending_count` | Defined migrations whose description is not recorded. |
| `up_to_date` | `True` when nothing is pending. |
| `unknown` | Recorded descriptions no longer defined by the code. |
| `duplicate_descriptions` | Descriptions recorded more than once. |
| `database_exists` | `False` when the path does not exist; all migrations are then pending. |

`plan` never creates the database and exits `0` even when migrations are
pending — it is a report, not an action.

## `backup --database PATH --output PATH [--force]`

Creates a consistent copy with `sqlite3.Connection.backup()` from a read-only
source connection, so committed WAL contents are included. Safety rules:

- the source must be an existing regular file and the destination must differ
  from it — refused even with `--force`;
- the destination may not be a symbolic link;
- an existing destination is refused unless `--force` is given, making the
  replacement an explicit, confirmed action. In an interactive shell
  `--force` additionally prompts for the literal `yes`. A declined prompt
  changes nothing.

The copy is created at a temporary path in the destination directory and then
linked into place (create-only) or atomically replaced (with `--force`); the
temporary file is removed on failure. The report includes `source`, `backup`,
`created`, `overwritten`, `method`, `size_bytes` and the backup's `sha256`.

## `verify --backup PATH [--expect SHA256]`

Computes a chunked SHA-256 digest of a backup and reports `algorithm`,
`sha256`, `size_bytes`, `is_sqlite` (header check) and `ok`. With `--expect`,
the digest is compared with the given 64-character hex value (an optional
`sha256:` prefix is accepted) and `matches_expected` is added. Exit code is
`1` on a digest mismatch or a non-SQLite file; `2` on bad input (missing file,
malformed digest).
Feeding the digest printed by `backup` into `--expect` gives a round-trip
integrity check.

## Tests

`tests/test_migration_helper_tool.py` covers initialized and legacy databases,
missing paths, partial/duplicate/unknown migration records, WAL-content
backups, source immutability, create-only and confirmed-overwrite behaviour,
interactive confirmation, digest matching and tampering. Run only this module:

```sh
python3 -m unittest discover -s tests -p 'test_migration_helper_tool.py' -v
```

## Limitations

- The helper reports migration state; it does not apply migrations. Use the
  application's `db.initialize()` for that.
- `plan` compares descriptions only, so a record with a hand-edited version is
  still considered applied; the `version` is reported verbatim for review.
- `verify` checks the file digest and SQLite header, not a full
  `PRAGMA integrity_check` of the backup.
- As with `schema_audit`, the expected schema is a curated snapshot: update
  that module when the API surface changes.
