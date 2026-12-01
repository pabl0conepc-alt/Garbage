# Database schema and grants audit (offline catalog exports)

`garbage_intel/db_audit_offline.py` audits tables, grants and roles from a
catalog export the analyst produced on a database they are authorised to
audit. It covers the twelve verbs of the "Auditoria de banco" backlog area
(stage 007). It never connects to a database, never opens a SQLite file,
never runs SQL and never reads column data.

## Producing the export

Run read-only catalog queries and save the rows as one JSON object. The keys
are the section names below; each holds the rows as objects. Example for
PostgreSQL with `psql`:

```sql
\pset format unaligned
\pset tuples_only on
SELECT json_build_object(
  'engine', 'postgresql',
  'database', current_database(),
  'columns', (SELECT json_agg(c) FROM (
      SELECT table_schema, table_name, column_name, data_type, is_nullable
      FROM information_schema.columns
      WHERE table_schema NOT IN ('pg_catalog', 'information_schema')) c),
  'table_privileges', (SELECT json_agg(p) FROM (
      SELECT grantee, table_schema, table_name, privilege_type, is_grantable
      FROM information_schema.table_privileges
      WHERE table_schema NOT IN ('pg_catalog', 'information_schema')) p),
  'roles', (SELECT json_agg(r) FROM (
      SELECT rolname, rolsuper, rolcanlogin, rolcreaterole, rolcreatedb, rolbypassrls
      FROM pg_roles) r));
```

MySQL and SQL Server expose the same `information_schema.columns` and
`information_schema.table_privileges` columns; upper-case column names are
accepted. For SQLite:

```sql
SELECT json_object('engine', 'sqlite', 'database', 'name.sqlite3',
  'sqlite_master', json_group_array(json_object('type', type, 'name', name,
                                                'tbl_name', tbl_name, 'sql', sql)))
FROM sqlite_master;
```

| Section | Source rows | Item produced |
|---|---|---|
| `columns` | `information_schema.columns` | one `table` item per table, columns sorted by name |
| `table_privileges` | `information_schema.table_privileges` | one `grant` item per grantee, object and privilege |
| `roles` | `pg_roles` | one `role` item with `superuser`, `login`, `createrole`, `createdb`, `bypassrls` |
| `sqlite_master` | `sqlite_master` | `table`, `view`, `index` or `trigger` item with the SHA-256 of its SQL |

Each item carries a provenance locator written as a filter, for example
`table_privileges(grantee=app_rw, table_schema=public, table_name=orders,
privilege_type=INSERT)`, so the locator still holds when the rows come in a
different order.

## Data that is never kept

Role rows keep only the five attributes above. `rolpassword`, comments,
e-mail addresses and any other field are dropped, and only their count
appears in the totals. Role names stay because a grant audit needs them. They
are database principals, not records about people. Column names are read to
find credential-like columns (`password_hash`, `api_token`, `client_secret`,
`apiKey`). Words are matched whole, so `footprint` and `passenger_count` do
not match. Column values never enter the export.

## Verbs

| Verb | Function | Output |
|---|---|---|
| inventariar | `inventory_db` | items sorted by key |
| validar | `validate_db` | `GRANT_UNKNOWN_ROLE`, `GRANT_UNKNOWN_OBJECT`, `PRIVILEGE_UNKNOWN`, `DUPLICATE_KEY`, `MISSING_FIELD` |
| classificar | `classify_db` | risk `high`/`medium`/`none`: write grants to PUBLIC, re-grantable grants, superuser or RLS-bypassing roles, tables with credential-like columns |
| comparar | `compare_db` | items added, removed, changed; per table: columns added, removed, type or nullability changed; per grant or role: field changes |
| detectar alterações | `detect_db_changes` | one verdict per change |
| correlacionar | `correlate_db` | privileges by role and by object; roles that can `SELECT` tables holding credential-like columns |
| explicar | `explain_db` | one sentence per item with its risk and provenance |
| exportar | `export_db` | JSON/JSON Lines (full items) or CSV/Markdown/HTML (summary rows) |
| gerar relatório | `report_db` | chosen sections plus the method |
| indexar | `index_db` | lookup by kind, grantee, object and column name |
| acompanhar | `track_db` | `changed`/`unchanged` against the previous export |
| verificar integridade | `verify_db_integrity` | `head` and `item_digests`; the list form locates the first differing item |

Known limits: column-level grants, role membership (`pg_auth_members`),
row-level security policies and default privileges are not read yet, so
`correlate_db` reports direct table grants only. A role reached through
membership is not shown.

## Limits and safety

- 10 MiB per export (the HTTP body cap of 1 MiB applies first), 500,000
  rows; deep JSON nesting is refused.
- Text is always parsed as JSON, never opened as a path; local callers pass
  a `pathlib.Path`.
- HTTP: twelve read-only `POST /api/db-audit/*` routes gated on
  `file-intelligence`, unknown fields refused. Screen: `web/views-db-audit.js`
  ("Auditoria de banco" under Registros), built by the shared
  `web/views-offline-domain.js` factory.

## Verification

```
python3 -m unittest tests.test_db_audit_offline -v
node --check web/views-db-audit.js web/views-offline-domain.js
python3 tools/check_feature_status.py
```
