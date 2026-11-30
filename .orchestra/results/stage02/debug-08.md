# ETAPA 002 (Fase B) — Debug agent D08 — Stage-02 status bookkeeping audit

Audit window: 2026-11-30T05:05Z → 05:16Z. Read-only except this report.

## Verdict

**CONDITIONAL PASS.** The status bookkeeping itself is internally consistent: 732
capabilities, contiguous IDs 1..59292, 81 proposals per capability, valid status
strings, counts matching the roadmap, 24/24 Git rows `existing`, 11/11 DAG tasks
`done`, and `python3 tools/check_references.py` exits 0. However, concurrent edits
by other agents during this audit moved 6 Git functions and 12 Git tests, so
**24 of 48 Git function/test citations in `FEATURE_STATUS.json` and 12 of 22
matrix rows in `docs/GIT_REPOSITORY.md` no longer point at the named definitions**.
`check_references.py` cannot catch this because it only checks file existence and
line bounds, not symbol identity. At the start of the audit all 48 Git citations
matched exactly; the drift was introduced while the audit was running.

## Defects

1. **Material — stale Git citation line numbers introduced by concurrent edits.**
   `git_reporting.py`, `git_integrity.py`, `tests/test_git_reporting.py` and
   `tests/test_git_integrity.py` were modified by other agents (visible in
   `git status`) after P11 closed the Git rows. Cited → current definition lines
   (verified with `grep -nE '^def …'` / `^    def …`):

   | Cited | Symbol | Current |
   |---|---|---|
   | `garbage_intel/git_reporting.py:873` | `track_git` | `:896` |
   | `garbage_intel/git_reporting.py:332` | `explain_git` | `:355` |
   | `garbage_intel/git_reporting.py:554` | `export_git` | `:577` |
   | `garbage_intel/git_reporting.py:699` | `git_report_sections` | `:722` |
   | `garbage_intel/git_integrity.py:478` | `validate_git` | `:540` |
   | `garbage_intel/git_integrity.py:505` | `verify_git_integrity` | `:567` |
   | `tests/test_git_reporting.py:31` | `test_statements_carry_reason_codes_and_provenance` | `:35` |
   | `tests/test_git_reporting.py:61` | `test_malformed_entries_become_issues_with_reason_codes` | `:65` |
   | `tests/test_git_reporting.py:98` | `test_all_formats_supported` | `:102` |
   | `tests/test_git_reporting.py:141` | `test_people_fields_omitted` | `:145` |
   | `tests/test_git_reporting.py:177` | `test_sections_are_validated_and_ordered` | `:181` |
   | `tests/test_git_reporting.py:191` | `test_method_statement_is_generated_from_supplied_data` | `:195` |
   | `tests/test_git_reporting.py:226` | `test_detects_added_removed_and_changed` | `:230` |
   | `tests/test_git_reporting.py:269` | `test_issue_changes_are_tracked` | `:273` |
   | `tests/test_git_integrity.py:148` | `test_accepts_well_formed_source` | `:164` |
   | `tests/test_git_integrity.py:170` | `test_reports_per_record_schema_errors_with_stable_codes` | `:186` |
   | `tests/test_git_integrity.py:273` | `test_matching_object_ids_and_declared_hashes` | `:331` |
   | `tests/test_git_integrity.py:289` | `test_tampered_object_reports_first_mismatch` | `:347` |

   All other cited Git functions (`compare_git_sources`, `detect_git_changes`,
   `correlate_git_records`, `inventory_git`, `classify_git`, `index_git`,
   `query_git_index`) and their tests still match their cited lines. Statuses,
   counts and the existence of every cited function/test remain correct; only
   the line anchors are stale.

2. **Minor — `docs/implementation/PROGRESS.md` is stale.** It still says
   `Current stage: 001 — backlog audit (Fase A/B complete, Fase C pending)`,
   `Debug corrections applied: 0`, and a single-stage ledger, while Stage 02 is
   11/11 done, 20 corrections are recorded in `FEATURE_STATUS.json`, and the
   roadmap closes the Git domain. This is a traceability inconsistency, not a
   data error.

3. **Minor — stage-02 task acceptance checkboxes are unchecked.** All
   `.orchestra/tasks/stage02-p*.md` files have `status: done` and
   `verification_status: done`, but every `- [ ]` acceptance criterion remains
   unchecked (0 `x` across 11 files). `.orchestra/dag.md` correctly shows
   `total_tasks: 11`, `completed: 11`, `failed: 0` and all 11 rows `done`; its
   bare `running` frontmatter key (line 5) is cosmetic.

4. **Informational — citation count differs from the assignment.** The brief
   says "1290 citations"; `.orchestra/history.md:60` records 1294. The current
   `check_references.py` reports `refs=1309` (unique explicit `path:line` tokens
   in `evidence`/`notes`), all resolving. Bare `:N` shorthand references are
   intentionally not covered by that script; spot-checks of ambiguous cases
   (e.g. `temporal_hunt.py:711`, `cti_export.py:327`) resolve to the intended
   source files. No missing or out-of-range explicit reference was found.

5. **Informational — concurrent test runs make combined Git-suite results
   unstable.** The documented 7-module command passed 193/193. Combined runs
   that included API/integration modules varied (217 tests / 2 failures, then
   232 tests / 1 `BrokenPipeError`) while other agents were running full-suite
   tests in the same tree. Do not interpret this as a status-bookkeeping defect;
   re-run once concurrent work settles.

## Commands

- `python3 - <<'PY' …` (JSON parse): 732 capabilities; 59,292 unique IDs;
  min 1, max 59292, 0 gaps; `proposal_count == 81` and `len(backlog_ids) == 81`
  for all rows; statuses only `existing/partial/planned/rejected/needs_research`;
  row counts 198/356/135/0/43 == `counts` field, sum 732; all 24 Git rows
  `existing`.
- `python3 tools/check_references.py` → `refs=1309 missing=0 out_of_range=0`, exit 0.
- `python3 -m json.tool docs/implementation/FEATURE_STATUS.json >/dev/null` → exit 0.
- `git diff --check` → exit 0 (no whitespace errors).
- Roadmap cross-check: status table 198/356/135/0/43 with proposal columns
  16038/28836/10935/0/3483, each == count × 81; 534 open queue entries match
  the 534 non-`existing` rows exactly; 0 Git rows in the open queue; 59 category
  headings sum to 534.
- `grep -nE '^def …' garbage_intel/git_*.py` and
  `grep -nE '^    def …' tests/test_git_*.py` → verified every cited Git symbol
  exists; final run exposed the 18 shifted definition lines listed above.
- `python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting -q` → `Ran 193 tests … OK`.
- `.orchestra/dag.md` read: 11 task rows, all `done`; all 11 task files `status: done`; all 11 result files present.

## Recommendation

1. After the other agents finish editing Git modules, re-run the symbol-level
   citation check and update the 18 line anchors in `FEATURE_STATUS.json` and
   `docs/GIT_REPOSITORY.md` (table above). Statuses and counts need no change.
2. Strengthen `tools/check_references.py` to verify that the named symbol in a
   citation actually appears at the cited line; the current bounds-only check
   gives false assurance after code moves.
3. Refresh `docs/implementation/PROGRESS.md` for Stage 02 (stage 002 complete,
   20 corrections, 7 downgrades, 24 Git rows closed) and tick the stage-02 task
   acceptance checkboxes, or drop the checkboxes if frontmatter status is the
   single source of truth.
4. Do not treat the flaky combined-suite results as regressions until they are
   reproduced after concurrent full-suite runs finish.
