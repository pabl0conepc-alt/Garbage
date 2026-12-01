# Offline temporal-series analysis — domain closure (ETAPA 003 / P14)

This document closes the nine open **Anomalias** capabilities in
`docs/implementation/FEATURE_STATUS.json` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`) (eight `partial`, one `planned`)
and records the three Anomalias rows that were already `existing`. Each row
below names a real function and a real test that can be checked in this
repository; the nine new rows carry the same citations in the status JSON.
The series work packages are T001–T013; this document is the bookkeeping
package T014.

## Scope and non-goals

The domain is a **pure, offline reader of analyst-supplied event series**. A
series is supplied as a list, mapping, JSON text or bytes and is normalised
through `series_common` before any other module sees it. Every verb is
deterministic, bounded and standard-library only.

There is deliberately **no live monitoring**, no scheduler or webhook, no
background thread, no socket or network call and no filesystem polling.
`watch_series()` compares two snapshots the caller supplies and persists state
only at an explicit operator-supplied path. Classification is a rule-based
**lead for review, not attribution**: it does not identify a person, actor or
cause. People, username and profile fields are not read or emitted; proximity
in time is never turned into a causal claim. Digest verification is **tamper
evidence only** — not a digital signature, trusted timestamp, proof of origin
or a trust anchor. There is no database, SQL or schema change and no write to
a supplied source.

API routes (`/api/series/*`) and the `web/views-series.js` screen are additive
and read-only; they expose the same offline functions and are gated on the
analytics module. They do not change the offline semantics above.

## Capability closure matrix

Function paths are `garbage_intel/`-relative; test paths are repository-relative.
Symbol names are exact; the tests named here exist and cover the cited
function. The last three rows retain their pre-ETAPA-003 citations unchanged.

| Verb | Capability (status before → after) | Function | Test |
| --- | --- | --- | --- |
| acompanhar | Acompanhar séries temporais (`partial` → `existing`) | `series_watch.py` `watch_series()`, `due_series_watches()`, `write_watch_state()` | `tests/test_series_watch.py` `test_first_run_is_baseline`, `test_changed_run_reports_added_and_removed_series_ids`, `test_one_catch_up_after_missed_slots` |
| classificar | Classificar séries temporais (`planned` → `existing`) | `series_classifier.py` `classify_series()`, `classify_series_set()` | `tests/test_series_classifier.py` `test_flat_fixture`, `test_spike_fixture`, `test_notes_state_review_lead_and_no_ml_dependency` |
| explicar | Explicar séries temporais (`partial` → `existing`) | `series_explain.py` `explicar()` (alias `explain_series`) | `tests/test_series_explain.py` `test_result_contract_and_provenance`, `test_all_three_primitives_are_composed`, `test_no_causal_claims_from_proximity` |
| exportar | Exportar séries temporais (`partial` → `existing`) | `series_export.py` `exportar()` (alias `export_series`), `exportar_result()` | `tests/test_series_export.py` `test_round_trip_preserves_series_id_and_provenance`, `test_formula_like_cells_are_prefixed`, `test_people_fields_are_omitted` |
| gerar relatório | Gerar relatório séries temporais (`partial` → `existing`) | `series_report.py` `series_report_sections()`, `render_series_report()` | `tests/test_series_report.py` `test_default_has_all_six_sections_and_method_statement`, `test_known_subset_selected_in_canonical_order` |
| indexar | Indexar séries temporais (`partial` → `existing`) | `series_index.py` `build_series_index()`, `query_series_index()`, `write_index()`, `read_index()` | `tests/test_series_index.py` `test_round_trips_byte_identically`, `test_sorted_by_series_id_and_limited`, `test_write_read_round_trip` |
| inventariar | Inventariar séries temporais (`partial` → `existing`) | `series_catalog.py` `inventory_series()` | `tests/test_series_catalog.py` `test_input_order_does_not_change_series_id_or_catalog_json`, `test_provenance_systems_are_kept_in_separate_entries`, `test_duplicate_native_ids_are_reported` |
| validar | Validar séries temporais (`partial` → `existing`) | `series_validation.py` `validate_series()`, `series_schema_report()` | `tests/test_series_validation.py` `test_invalid_timestamp_maps_to_documented_code`, `test_aggregates_counts_deterministically` |
| verificar integridade | Verificar integridade séries temporais (`partial` → `existing`) | `series_integrity.py` `seal_series()`, `verify_series_seal()` | `tests/test_series_integrity.py` `test_head_is_stable_across_dict_key_order`, `test_edit_record_finds_first_mismatch_index` |
| comparar | Comparar séries temporais (already `existing`) | `temporal_hunt.py:1067` `compare_timelines()`, `:622` `compare_task_periodicity()` | `tests/test_w3_19b.py:192` |
| correlacionar | Correlacionar séries temporais (already `existing`) | `temporal_hunt.py:1459` `group_by_temporal_signature()`, `:543` `detect_frequency_shifts()` | `tests/test_w3_19b.py:148,321` |
| detectar alterações | Detectar alterações séries temporais (already `existing`) | `static_triage.py:1209` and `malware_triage.py:1168` `analyze_timestamp_anomalies()`, `temporal_hunt.py:543` | `tests/test_w3_17a.py:353`, `tests/test_w3_19b.py:29` |

## Building blocks

| Module | Responsibility | Detail |
| --- | --- | --- |
| `series_common.py` | `coerce_events()`, `normalise_timestamp()`, `series_key()`, `validate_events()`; shared limits and `Result` | [SERIES_COMMON.md](SERIES_COMMON.md) |
| `series_catalog.py` | `inventory_series()`; stable dedup, undated counting, separated provenance | [SERIES_CATALOG.md](SERIES_CATALOG.md) |
| `series_index.py` | `build_series_index()`, `query_series_index()`, `write_index()`, `read_index()`; explicit-path persistence | [SERIES_INDEX.md](SERIES_INDEX.md) |
| `series_validation.py` | `validate_series()`, `series_schema_report()`, `assert_parseable_series()`; documented reason codes | [SERIES_VALIDATION.md](SERIES_VALIDATION.md) |
| `series_integrity.py` | `seal_series()`, `verify_series_seal()`; SHA-256 head and per-record hash chain | [SERIES_INTEGRITY.md](SERIES_INTEGRITY.md) |
| `series_classifier.py` | `classify_series()`, `classify_series_set()`; deterministic rules, no ML dependency | [SERIES_CLASSIFIER.md](SERIES_CLASSIFIER.md) |
| `series_explain.py` | `explicar()`/`explain_series()`; annotated, timezone and anomaly statements with sources | [SERIES_EXPLAIN.md](SERIES_EXPLAIN.md) |
| `series_export.py` | `exportar()`/`export_series()`, `exportar_result()`; JSON/CSV/Markdown serializers | [SERIES_EXPORT.md](SERIES_EXPORT.md) |
| `series_report.py` | `series_report_sections()`, `render_series_report()`; six selectable sections and method statement | [SERIES_REPORT.md](SERIES_REPORT.md) |
| `series_watch.py` | `watch_series()`, `due_series_watches()`; manual baseline/change tracking | [SERIES_WATCH.md](SERIES_WATCH.md) |
| `api.py` | Read-only `/api/series/*` routes, gated on analytics; `views-series.js` static asset | [API_REFERENCE.md](API_REFERENCE.md) |

Data flows one way: supplied events → `series_common` → `series_catalog` and
`series_index` → `series_validation` / `series_integrity` / `series_classifier`
/ `series_explain` → `series_export` / `series_report` → `series_watch`.
No later stage writes back to an earlier one or to the source.

## Bounds and failure behaviour

- Malformed *content* becomes an issue with a stable reason code; it is never
  executed and processing continues within bounds.
- Invalid argument types fail closed with `TypeError` or `ValueError`; unknown
  formats, sections and annotation categories raise `ValidationError`.
- Counts, rows, columns, text and history are capped; overshoot is reported
  (`truncated`, counters) rather than hidden.
- Index and watch state are written atomically only inside an explicitly
  supplied operator directory; oversized or malformed state fails closed.
- Outputs are deterministic, ordered by stable series id and detached from
  input; inputs are copied and never mutated.
- No people fields are read or emitted; provenance is kept separate and never
  fused into an inferred identity.

## Verification

```sh
python3 -m unittest tests.test_series_common -v
python3 -m unittest tests.test_series_catalog -v
python3 -m unittest tests.test_series_index -v
python3 -m unittest tests.test_series_validation -v
python3 -m unittest tests.test_series_integrity -v
python3 -m unittest tests.test_series_classifier -v
python3 -m unittest tests.test_series_explain -v
python3 -m unittest tests.test_series_export -v
python3 -m unittest tests.test_series_report -v
python3 -m unittest tests.test_series_watch -v
python3 -m unittest tests.test_series_api -v
python3 -m unittest tests.test_series_integration -v
```

Fixtures are hand-crafted in memory or written under a temporary directory;
the integration test includes a socket guard and no test opens a network
connection.

## Status bookkeeping

`docs/implementation/FEATURE_STATUS.json` marks all twelve Anomalias
capabilities `existing`: nine moved from `partial`/`planned` with the exact
function and test citations above, and three already `existing` rows with
their original citations untouched. The total stays at 732 capabilities
(59,292 proposals); counts are `existing` 207, `partial` 348, `planned` 134,
`rejected` 0 and `needs_research` 43.
`docs/implementation/MASTER_ROADMAP.md` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`) records the same closure and removes
the Anomalias family from the open-capability queue.
