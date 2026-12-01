# Offline Git repository analysis — domain closure (ETAPA 002 / P11)

This document closes the 24 Git capabilities in
`docs/implementation/FEATURE_STATUS.json` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`): the 12 verbs of **Git e histórico**
(over commits, branches, tags and diffs) and the same 12 verbs of
**Integridade Git** (over objects, refs and packs). Each row below names a real
function and a real test that can be checked in this repository.

## Scope and non-goals

The Git domain is a **pure, offline reader of analyst-supplied data**. A source
is a `GitSource`, a mapping of bytes, or a local path normalised read-only by
`git_model.coerce_source()`. Every verb is deterministic, bounded and
standard-library only.

There is deliberately **no** `git` subprocess, no live repository watcher or
filesystem polling, no socket or network call, no scheduler or webhook, no
write to the supplied source, no database or schema change and no execution of
supplied bytes. `track_git()` compares snapshots the caller supplies; it does
not poll a repository. Verification is **tamper evidence only** — digest
recomputation over supplied bytes is not a signature, an external trust anchor,
a proof of who produced the data or an attribution. Commit `author`/`committer`
lines, e-mail addresses, usernames and any people data are never parsed or
emitted; inferred identities are never guessed.

API, UI and end-to-end integration wiring are separate stage-02 packages
(P08–P10) and are not claimed here. This document attests only to the offline
library functions, their tests and the status bookkeeping.

## Capability closure matrix

Function paths are `garbage_intel/`-relative; test paths are repository-relative.
Line numbers point at the `def` statement of each cited function/test as of
ETAPA 002/P11.

### Git e histórico — commits, branches, tags and diffs

| Verb | Function | Test |
| --- | --- | --- |
| acompanhar | `git_reporting.py:896` `track_git()` | `tests/test_git_reporting.py:230` `test_detects_added_removed_and_changed` |
| classificar | `git_inventory.py:758` `classify_git()` | `tests/test_git_inventory.py:240` `test_classify_accepts_an_inventory_report` |
| comparar | `git_compare.py:430` `compare_git_sources()` | `tests/test_git_compare.py:105` `test_reports_added_removed_and_changed_objects` |
| correlacionar | `git_compare.py:630` `correlate_git_records()` | `tests/test_git_compare.py:280` `test_links_refs_to_objects_and_commits_with_provenance` |
| detectar alterações | `git_compare.py:517` `detect_git_changes()` | `tests/test_git_compare.py:222` `test_flat_before_after_verdicts_with_reasons` |
| explicar | `git_reporting.py:355` `explain_git()` | `tests/test_git_reporting.py:35` `test_statements_carry_reason_codes_and_provenance` |
| exportar | `git_reporting.py:577` `export_git()` | `tests/test_git_reporting.py:102` `test_all_formats_supported` |
| gerar relatório | `git_reporting.py:722` `git_report_sections()` | `tests/test_git_reporting.py:181` `test_sections_are_validated_and_ordered` |
| indexar | `git_inventory.py:840` `index_git()`, `:921` `query_git_index()` | `tests/test_git_inventory.py:256` `test_index_is_serializable_and_queryable` |
| inventariar | `git_inventory.py:518` `inventory_git()` | `tests/test_git_inventory.py:73` `test_catalog_is_stable_deduplicated_and_sorted`, `:90` `test_per_field_provenance_present` |
| validar | `git_integrity.py:540` `validate_git()` | `tests/test_git_integrity.py:164` `test_accepts_well_formed_source` |
| verificar integridade | `git_integrity.py:567` `verify_git_integrity()` | `tests/test_git_integrity.py:331` `test_matching_object_ids_and_declared_hashes` |

### Integridade Git — objects, refs and packs

| Verb | Function | Test |
| --- | --- | --- |
| acompanhar | `git_reporting.py:896` `track_git()` | `tests/test_git_reporting.py:273` `test_issue_changes_are_tracked` |
| classificar | `git_inventory.py:758` `classify_git()` | `tests/test_git_inventory.py:210` `test_categories_and_reason_codes_are_deterministic` |
| comparar | `git_compare.py:430` `compare_git_sources()` | `tests/test_git_compare.py:138` `test_compares_packs_by_stable_key` |
| correlacionar | `git_compare.py:630` `correlate_git_records()` | `tests/test_git_compare.py:314` `test_links_commit_to_tree_and_parents` |
| detectar alterações | `git_compare.py:517` `detect_git_changes()` | `tests/test_git_compare.py:251` `test_verdict_totals_use_full_data_even_when_output_is_capped` |
| explicar | `git_reporting.py:355` `explain_git()` | `tests/test_git_reporting.py:65` `test_malformed_entries_become_issues_with_reason_codes` |
| exportar | `git_reporting.py:577` `export_git()` | `tests/test_git_reporting.py:145` `test_people_fields_omitted` |
| gerar relatório | `git_reporting.py:722` `git_report_sections()` | `tests/test_git_reporting.py:195` `test_method_statement_is_generated_from_supplied_data` |
| indexar | `git_inventory.py:840` `index_git()`, `:921` `query_git_index()` | `tests/test_git_inventory.py:282` `test_index_links_objects_to_ref_targets` |
| inventariar | `git_inventory.py:518` `inventory_git()` | `tests/test_git_inventory.py:141` `test_pack_index_objects_are_linked_to_loose_objects` |
| validar | `git_integrity.py:540` `validate_git()` | `tests/test_git_integrity.py:186` `test_reports_per_record_schema_errors_with_stable_codes` |
| verificar integridade | `git_integrity.py:567` `verify_git_integrity()` | `tests/test_git_integrity.py:347` `test_tampered_object_reports_first_mismatch` |

The two families share the same verb functions because the verbs are defined
once over the shared snapshot shape; the tests above are distinct and cover
both commit/branch/tag/diff records and object/ref/pack records.

## Building blocks

| Module | Responsibility | Detail |
| --- | --- | --- |
| `git_model.py` | `GitSource`, `coerce_source()`, `canonical()`, `stable_id()`, `validate_source()`; shared limits and `Result` | [GIT_MODEL.md](GIT_MODEL.md) |
| `git_objects.py` | `read_loose_object()`, `read_pack_index()`, `read_pack_entry()`/`read_pack_entries()`; bounded zlib and delta resolution, digest checks | [GIT_OBJECTS.md](GIT_OBJECTS.md) |
| `git_refs.py` | `read_refs()`, `refs_of()`; HEAD, loose refs, packed-refs, annotated tags, cycle bounds | [GIT_REFS.md](GIT_REFS.md) |
| `git_inventory.py` | `inventory_git()`, `classify_git()`, `index_git()`, `query_git_index()` | [GIT_INVENTORY.md](GIT_INVENTORY.md) |
| `git_compare.py` | `compare_git_sources()`, `detect_git_changes()`, `correlate_git_records()` | [GIT_COMPARE.md](GIT_COMPARE.md) |
| `git_integrity.py` | `validate_git()`, `verify_git_integrity()`; first mismatch, declared hashes | [GIT_INTEGRITY.md](GIT_INTEGRITY.md) |
| `git_reporting.py` | `explain_git()`, `export_git()`, `git_report_sections()`, `track_git()` | [GIT_REPORTING.md](GIT_REPORTING.md) |

Data flows one way: supplied bytes/path → `git_model` → `git_objects` and
`git_refs` → `git_inventory` / `git_compare` / `git_integrity` → `git_reporting`.
No later stage writes back to an earlier one or to the source.

## Bounds and failure behaviour

- Oversized sources and counts fail closed with `GitLimitError`.
- Invalid argument types raise `TypeError`/`ValueError`.
- Malformed *content* becomes an issue with a stable reason code; it is never
  executed and processing continues within bounds.
- Outputs are bounded, deterministic and ordered by stable ids; inputs are
  copied and never mutated.
- Nested collections have explicit caps (objects, refs, packs, statements,
  rows, columns, changes, report sections); overshoot is reported, not hidden.
- There are no timestamps, no scheduler and no wall-clock values in results.

## Verification

```sh
python3 -m unittest tests.test_git_model -v
python3 -m unittest tests.test_git_objects -v
python3 -m unittest tests.test_git_refs -v
python3 -m unittest tests.test_git_inventory -v
python3 -m unittest tests.test_git_compare -v
python3 -m unittest tests.test_git_integrity -v
python3 -m unittest tests.test_git_reporting -v
```

Every fixture is hand-crafted in memory or written under a temporary directory;
no test starts a Git process or opens a network connection.

## Status bookkeeping

`docs/implementation/FEATURE_STATUS.json` marks all 24 Git capabilities
`existing`, with one cited function and one cited test per row, and keeps the
total at 732 capabilities (59,292 proposals). Its counts are
`existing` 198, `partial` 356, `planned` 135, `rejected` 0 and
`needs_research` 43. `docs/implementation/MASTER_ROADMAP.md` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`) records the same
closure and removes the two Git families from the open-capability queue.
