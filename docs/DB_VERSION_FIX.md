# Schema version divergence (diagnostic constant vs applied migrations)

## Cause

`garbage_intel/db.py` declared `SCHEMA_VERSION = 17` while `MIGRATIONS` holds 20
entries. The constant is only diagnostic: `initialize()` applies migrations from
the `MIGRATIONS` tuple and records them in `schema_migrations`; the only runtime
consumer is `workspace.system_info()`, which feeds `/api/system`. Commit
`8eeb0a1` unified two development lines that had numbered migrations 10-12
differently, renumbered the main line through 17 and appended the remaining
migrations as 18-20, but left the diagnostic constant at 17. Legacy databases
with colliding version numbers are handled by `initialize()`, so no migration
logic depended on the constant.

## Fix

- Set `SCHEMA_VERSION = 20` (no table structures or migration order changed).
- Added `tests/test_db_version.py` asserting `SCHEMA_VERSION == len(MIGRATIONS)`
  and that `/api/system` and the `schema_migrations` ledger agree.

Future migrations must bump the constant alongside `MIGRATIONS`; the test fails
if they drift again.
