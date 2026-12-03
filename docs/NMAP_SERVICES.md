# Nmap services inventory (offline)

`garbage_intel/nmap_offline.py` implements twelve read-only analysis verbs over
an Nmap XML export supplied by the analyst. It never invokes Nmap, never opens
a socket and never executes input.

## Verbs

| Verb | Function |
|---|---|
| inventariar | `inventory_nmap` |
| validar | `validate_nmap` |
| classificar | `classify_nmap` |
| comparar | `compare_nmap` |
| detectar alterações | `detect_nmap_changes` |
| correlacionar | `correlate_nmap` |
| explicar | `explain_nmap` |
| exportar | `export_nmap` |
| gerar relatório | `report_nmap` |
| indexar | `index_nmap` |
| acompanhar | `track_nmap` |
| verificar integridade | `verify_nmap_integrity` |

## Limits and safety

- XML text/bytes or a read-only filesystem path; 10 MiB, 20 000 hosts and
  200 000 elements are hard bounds; DTD/ENTITY declarations are refused.
- ElementTree is used without external entity resolution; malformed data
  becomes issues with stable reason codes; invalid argument types raise.
- All output is deterministic, bounded and free of people/username fields.
- Correlation links technical records only (host ↔ address ↔ port/service).
- Integrity output is tamper evidence, not a signature or a trusted timestamp.
- The HTTP surface (`/api/nmap/*`, twelve POST routes) is read-only, gated on
  `file-intelligence`, rejects unknown fields and uses the ordinary 1 MiB body cap.
- `web/views-nmap.js` renders escaped text nodes only, with no HTML sinks.

## Verification

```
python3 -m unittest tests.test_nmap_offline -q
node --check web/views-nmap.js
python3 -m unittest tests.test_ui_assets tests.test_api_routes_improvements -q
```

Scope note: active scanning, target contact and third-party Nmap invocation
are explicitly out of scope.

## Review 2026-12-01

The module was merged in PR #66 without an independent review. A review pass
found and fixed these defects; each one has a regression test in
`tests/test_nmap_offline.py`.

| Defect | Effect | Fix |
|---|---|---|
| Host id was the digest of the whole record | A port opening on a known host showed up as one host removed and one added; `changed` was always empty | `host_key` derives the id from the declared addresses; content changes now land in `changed` |
| `by_port` mapped a port to a single host | With port 22 on many hosts, the index kept only the last one | Each port maps to the sorted list of host ids |
| Markdown and HTML export split CSV lines on commas | Cells with JSON broke into extra columns and kept CSV quote doubling | Tables are built from the records; `|` is escaped in Markdown, HTML is escaped |
| `first_mismatch` compared every host digest with the head digest | Any wrong digest reported position 0, which pointed at nothing | A string is compared with `head` (`DIGEST_MISMATCH`, no position); the `item_digests` list form reports the first differing position |
| A list with non-object items raised `AttributeError` | Contract says invalid types raise `TypeError` | `_records` checks the item type |
| A host repeated in one export was kept twice under different ids | Duplicate inventory rows | Repeated hosts are merged, ports united by protocol and number |
| One test compared a value with itself | It could not fail | Replaced by a merge test over a duplicated export |

The integrity tab of `web/views-nmap.js` now takes the declared digest, as a
string or as a JSON list, and the API accepts both forms.
