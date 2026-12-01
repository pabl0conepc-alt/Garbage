# Endpoint inventory (offline osquery and Fleet exports)

`garbage_intel/endpoint_offline.py` reads a host inventory the analyst
exported from osquery or Fleet and answers the twelve backlog verbs for the
"Inventário endpoint" area (backlog stage 006). It never runs osquery, never
calls Fleet, never contacts a host and never executes input.

## Accepted exports

| Shape | Example | Detected as |
|---|---|---|
| Fleet hosts list | `{"hosts": [{"uuid": ..., "hostname": ..., "software": [...]}]}` | `fleet` |
| Fleet single host | `{"host": {...}}` | `fleet` |
| osquery snapshot | `{"host": {...}, "tables": {"system_info": [...], "deb_packages": [...]}}`, or a list of them | `osquery-snapshot` |
| osquery results log | JSON Lines from `osqueryd --logger_plugin=filesystem` | `osquery-log` |

Tables read: `system_info`, `os_version`, `osquery_info`, `listening_ports`
and the package tables `programs`, `deb_packages`, `rpm_packages`, `apps`,
`homebrew_packages`, `chocolatey_packages`, `python_packages`,
`npm_packages`, `portage_packages`, `pkg_packages`, `atom_packages`. Other
tables are counted under `tables` and not interpreted. In a results log, a
`snapshot` replaces the table; `added`/`removed` differentials are applied
in line order; the query name may carry a pack prefix
(`pack_inventory_deb_packages`).

Host identity, strongest first: osquery/Fleet `uuid`, `hardware_serial`,
`hostIdentifier`, `hostname`. A hostname-only host is kept with a
`WEAK_IDENTITY` issue; a host with none of them is dropped with
`NO_IDENTITY`. The same identity twice in one export is merged
(`DUPLICATE_HOST_MERGED`).

## People data

Tables about accounts, sessions or personal activity (`users`,
`logged_in_users`, `last`, `shell_history`, `groups`, `authorized_keys`,
browser extension tables, `wifi_networks`, keychain tables and others in
`PEOPLE_TABLES`) are never read. Fleet `users`, `device_mapping` and
`end_users` are dropped. Any field whose name denotes a person (`username`,
`email`, `uid`, `owner`, ...) is removed from every output. Totals report
how many were omitted; the values are never echoed.

## Verbs

| Verb | Function | Output |
|---|---|---|
| inventariar | `inventory_endpoint` | host records with per-field provenance |
| validar | `validate_endpoint` | issues with stable codes; warnings do not invalidate |
| classificar | `classify_endpoint` | OS family and exposure class (`exposes-services`, `loopback-only`, `no-listeners`, `no-port-data`) with reason codes |
| comparar | `compare_endpoint` | hosts added/removed/changed; per changed host: field changes, software added/removed/version changed, ports opened/closed |
| detectar alterações | `detect_endpoint_changes` | one verdict per change |
| correlacionar | `correlate_endpoint` | host to package/port links, packages and primary IPs shared by hosts |
| explicar | `explain_endpoint` | one descriptive statement per host with its provenance |
| exportar | `export_endpoint` | JSON/JSON Lines (full records) or CSV/Markdown/HTML (summary rows) |
| gerar relatório | `report_endpoint` | chosen sections plus the method |
| indexar | `index_endpoint` | lookup by id, package, port, OS family and hostname |
| acompanhar | `track_endpoint` | `changed`/`unchanged` against the previous export |
| verificar integridade | `verify_endpoint_integrity` | `head` and `item_digests`; a list of digests locates the first differing host |

## Limits and safety

- 10 MiB per export (the HTTP body cap of 1 MiB applies first), 20,000 hosts,
  500,000 rows, 50,000 packages per host; deep JSON nesting is refused.
- Text is always parsed as JSON or JSON Lines, never opened as a path. Local
  callers pass a `pathlib.Path` to read a file.
- CSV cells starting with `=`, `+`, `-` or `@` are prefixed with `'`;
  Markdown escapes `|`; HTML escapes markup.
- Integrity output is tamper evidence, not a signature or a trusted timestamp.
- HTTP: twelve read-only `POST /api/endpoint/*` routes gated on
  `file-intelligence`, unknown fields refused. Screen: `web/views-endpoint.js`
  ("Inventário de endpoints" under Registros), text output only.

Shared helpers (canonical JSON, people filter, digests, table export) are in
`garbage_intel/offline_common.py` for the next backlog domains.

## Verification

```
python3 -m unittest tests.test_endpoint_offline -v
node --check web/views-endpoint.js
python3 tools/check_feature_status.py
```

Out of scope: live queries, osquery/Fleet API calls, remote actions on
hosts, and anything about the people who use them.
