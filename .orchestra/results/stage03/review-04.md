# R4 — ETAPA 003 (Fase C) status/doc consistency review

Reviewer: R4. Read-only scope: `docs/implementation/FEATURE_STATUS.json`,
`MASTER_ROADMAP.md`, `PROGRESS.md`, `STAGE01_AUDIT.md`, `KNOWN_FAILURES.md`,
`docs/SERIES_ANALYSIS.md`, `README.md`, `DEVELOPMENT_STATUS.md`,
`docs/TESTING.md`, the test guard files and `.orchestra/dag.md`.
No scope file was modified; no `git add` / `git commit` was run. This report is
the only file written by this reviewer.

## Verdict

**CONDITIONAL FAIL (closure bookkeeping) — 2 blocking and 4 non-blocking defects.**
The capability/citation/route invariants of ETAPA 003 are all correct: 732
capabilities with contiguous, unique proposal IDs and 81 proposals each; status
counts 207/348/134/0/43 exactly matching the roadmap; all 12 Anomalias rows
`existing` with resolvable functions/tests; 1305 references resolve with 0
missing and 0 out-of-range; and all three route guards plus the live
`api.ROUTES` agree on 315. The failure is entirely in status/documentation
closure: the documented suite count is still the stage-002 baseline and is
stale by ~344 discoverable tests, `PROGRESS.md` still says Fase B is in
progress although `.orchestra/history.md` records Fase B complete at 11:30,
and `KNOWN_FAILURES.md` still asks for ETAPA 002 work that is already done.
None of this indicates a code or capability gap.

## Defects

1. **BLOCKING — documented test counts are stale and the guard gives a false
   pass.** `README.md:333`, `DEVELOPMENT_STATUS.md:11` and `docs/TESTING.md:31`
   all claim **4465 tests run, OK (5 skipped) / 4460 executed**, and
   `python3 tools/check_test_count_docs.py` exits 0 because its
   `MEASURED_RUN`/`MEASURED_SKIPPED` are *pinned* to 4465/5. In the live tree
   `unittest.defaultTestLoader.discover('tests', pattern='test*.py',
   top_level_dir='tests')` finds **4809 tests** (D08 measured 4759 earlier;
   the Fase B debug pass added ~50 more test methods). **Unmeasured by this
   review:** the full `python3 -m unittest discover -s tests -q` run started in
   the background at review time was terminated by the 600 s timeout
   (exit 143 / SIGTERM) with an **empty log (0 lines)** and no
   `Ran N tests ... OK (skipped=S)` summary; no completed full-suite summary
   exists in `.orchestra/results/stage02/*suite*.log` either. Therefore the
   exact current run/skip counts are **not claimed here**; only the discovery
   delta is measured. Treat 4809 as discovery, not as a measured
   result — re-measure, then update all three docs **and** the pinned guard
   together (as in `tests/test_check_test_count_docs.py`). This is the same
   blocking finding stage02 R4 raised; it is still unresolved.

2. **BLOCKING — ETAPA 003 closure is not reflected in `PROGRESS.md`.**
   `PROGRESS.md:4` reads `Current stage: 003 — Anomalias domain closed (Fase A
   done, Fase B verification in progress)` and `:17` lists stage 003 as `Fase B
   in progress`, while `.orchestra/history.md:116` records `[11:30] ETAPA 003
   Fase B complete — 10 agents, 43 bugs fixed across series modules and API`.
   There is no `ETAPA 003 Fase C complete` marker. D08 raised this as blocking
   defect D01; only the counts/stage number were partly corrected, not the
   Fase B status. `docs/implementation/KNOWN_FAILURES.md` is likewise not a
   closure document (see defect 3).

3. **MEDIUM — `KNOWN_FAILURES.md` still describes the pre-ETAPA-002 baseline.**
   Title (`:1`) says "before ETAPA 002 changes" with 4249 tests / 13 failures /
   2 errors; `Required action` (`:19-23`) still instructs the reader to assign
   ETAPA 002 Fase B debug agents; `:27` says the e2e route guard was updated
   from 297 to **306**, but the guard is now **315**; `:17` says the
   test-count guard docs have 4 failures. All five named failure groups now
   pass: `python3 -m unittest tests.test_w6_fix_07 tests.test_w3_consistency
   tests.test_w10_gap_24b tests.test_w3_24c tests.test_check_test_count_docs -q`
   → `Ran 95 tests ... OK`. Nothing in the file records ETAPA 003 closure.

4. **LOW — stale bookkeeping metadata.**
   - `.orchestra/dag.md:5` is a bare `running` line inside the YAML frontmatter
     (no `status:` key), although all 14 task rows are `done`. Root cause is
     `tools/orchestra_collect_stage.py:70`, which substitutes bare
     `done`/`running` for `status: ...`; `orchestra_fix_review_findings.py:76`
     uses the correct `status:` form. `.orchestra/config.md:4` also still says
     `status: running` (no stage-003 closure marker).
   - `MASTER_ROADMAP.md:665` heading `## Closed domains (ETAPA 002)` contains
     the Anomalias/ETAPA 003 closure block at `:672-676`; the heading should be
     generic or a separate ETAPA 003 heading added.
   - `FEATURE_STATUS.json:2` and `MASTER_ROADMAP.md:3` still say
     `Generated: 2026-11-30T04:40:08+00:00` although both were edited for
     stage-03 closure (P14/D08).
   - `tests/test_e2e.py:171-172` comment lists `190 + 107 W3 + 9 Git + 9
     séries + 9 rotas aditivas` (= 324) while the asserted total at `:173` is
     315; the last clause double-counts the Git routes.

5. **LOW — `docs/TESTING.md` does not mention the ETAPA 003 additions.**
   `:39` credits "the additive read-only Git readers and the nine `/api/git/*`
   routes" but no series modules, the nine `/api/series/*` routes or the 273
   series tests, even though the measured suite changes are dominated by them.
   `README.md` has no ETAPA 003/Anomalias closure note either.

## Confirmed correct (no defect)

- `FEATURE_STATUS.json`: 732 capabilities; status histogram recomputed from
  rows = `{existing: 207, partial: 348, planned: 134, rejected: 0,
  needs_research: 43}`, `unclassified: []`, sum 732; exactly matching the
  `MASTER_ROADMAP.md:12-18` table and `PROGRESS.md:5`.
- Proposal IDs: 59,292 unique integers forming the exact contiguous range
  1..59292; every capability has exactly 81 `backlog_ids`.
- All 12 `Anomalias` rows are `existing`; their named functions and tests
  (`watch_series`, `classify_series`, `compare_timelines`,
  `group_by_temporal_signature`, `analyze_timestamp_anomalies`, `explicar`,
  `exportar`, `series_report_sections`, `build_series_index`,
  `inventory_series`, `validate_series`, `seal_series`, plus aliases) exist at
  the cited files/lines. `docs/SERIES_ANALYSIS.md:1-52` closure matrix agrees.
- `python3 tools/check_references.py` → `refs=1305 missing=0 out_of_range=0`.
  A dry-run of `orchestra_refresh_citations.refresh()` over ten scope docs
  reports **0** stale symbol:line citations; a stricter scan of 740
  `` `path:line` `symbol` `` forms found 18 non-`def` citations to constants or
  usage lines (e.g. `SECTIONS`, `_MAGIC`, `build_report(args...)`), which are
  intentional evidence pointers, not drift. The earlier stale `_w3_analyze`
  citation (D08 D03) is fixed: JSON now cites `api.py:1198`, the real `def`.
- Route-count guards all expect **315**: `tests/test_e2e.py:173`,
  `tests/test_api_routes_improvements.py:67`,
  `tests/test_w3_24c.py:373`; live `len(api.ROUTES) == 315`, with 107 W3 routes
  (26 GET / 81 POST).
- `.orchestra/dag.md`: `total_tasks: 14`, `completed: 14`, `failed: 0`; every
  T001–T014 row `done`; all 14 `stage03-p*.md` result notes exist.
- `STAGE01_AUDIT.md:9-15` explicitly labels its 181/360/148/0/43 numbers as a
  Fase A snapshot, so they are not a contradiction of the final counts.

## Commands

| # | Command (read-only unless noted) | Result |
| --- | --- | --- |
| 1 | `python3 tools/check_references.py` | `refs=1305 missing=0 out_of_range=0`, exit 0 |
| 2 | Python JSON/AST scan of `FEATURE_STATUS.json` | 732 caps; 81 ids each; 1..59292 contiguous, 0 gaps/0 dups; counts 207/348/134/0/43 |
| 3 | Python check of 12 Anomalias rows (file, line, `def` symbol/alias) | 12/12 `existing`, 0 unresolved |
| 4 | Python dry-run of `tools/orchestra_refresh_citations.refresh()` on 10 scope docs (no writes) | 0 stale def-based citations in all docs |
| 5 | Python strict scan of 740 `` `path:line` `symbol` `` forms in 10 scope docs | 0 missing files, 0 out-of-range; 18 constant/usage pointers (not drift) |
| 6 | `grep` route guards + `python3 -c "from garbage_intel.api import ROUTES; print(len(ROUTES))"` | guards 315/315/315; live 315 |
| 7 | `python3 tools/check_test_count_docs.py` | exit 0; 4465/5 in all three docs, pinned baseline (false pass) |
| 8 | Python `unittest.defaultTestLoader.discover(...)` + flatten | **4809** discovered tests (unmeasured run result) |
| 9 | `python3 -m unittest tests.test_w6_fix_07 tests.test_w3_consistency tests.test_w10_gap_24b tests.test_w3_24c tests.test_check_test_count_docs -q` | `Ran 95 tests ... OK` (192.99 s) |
| 10 | `python3 -m unittest discover -s tests -q` (background) | terminated at 600 s timeout, exit 143 (SIGTERM), log 0 lines → no measured result; counts labelled unmeasured |
| 11 | `sed -n '1,8p' .orchestra/dag.md | cat -A`; `grep -n status .orchestra/config.md`; `grep -n 'Ran [0-9]* tests' .orchestra/results/stage02/*suite*.log` | bare `running` frontmatter; config `running`; no completed suite summary |

## Recommendation

- **Hold the ETAPA 003 "closure verified" sign-off** until a completed full
  suite writes a `Ran N tests ... OK (skipped=S)` summary. Then update
  `README.md`, `DEVELOPMENT_STATUS.md`, `docs/TESTING.md` **and**
  `tools/check_test_count_docs.py` / `tests/test_check_test_count_docs.py`
  together with the measured numbers; do not bump the guard from a discovery
  count.
- Update `PROGRESS.md:4,8,17` to `Fase B complete — Fase C review (or closed)`
  and add an explicit `ETAPA 003 Fase C complete` line to
  `.orchestra/history.md`; set `.orchestra/config.md:4` to a closed/done state.
- Retire or add a closure addendum to `KNOWN_FAILURES.md`: mark the five
  baseline groups resolved (95 tests OK), replace the 306 route claim with
  315, and remove the instruction to assign ETAPA 002 Fase B agents.
- Fix the low-level bookkeeping: give `.orchestra/dag.md:5` a proper
  `status: done` key (and repair `tools/orchestra_collect_stage.py:70`), split
  the ETAPA 003 block out of the "Closed domains (ETAPA 002)" heading, refresh
  the two `Generated:` timestamps, correct the `test_e2e.py:171-172` comment,
  and mention the series modules/routes in `docs/TESTING.md`/`README.md`.
- Re-run `check_references.py`, the citation dry-run and the five targeted
  guard groups after those edits. No code change in the series domain is
  required by this review.
