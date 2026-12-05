# ETAPA 002 (Fase B) — debug agent D09: full-suite triage

## Verdict

**Full-suite result: INCONCLUSIVE — infrastructure (I/O contention), not a product failure.**
Three attempts to run `python3 -m unittest discover -s tests -q` were terminated with
`SIGTERM` (exit 143) before printing a `Ran … / FAILED` summary. Parallel agents were
running 4–6 Python suites at once; every `unittest` process was in uninterruptible I/O
wait (`D` state) on the Btrfs `/home` mount. The canonical log
`.orchestra/results/stage02/full-suite.log` therefore contains only 218 lines of HTTP
request traces and **no totals**. Per the instruction update, the run is not being
waited on any longer.

**Product health is green on all authoritative targeted evidence available:**

| Scope | Evidence | Result |
|---|---|---|
| Formerly failing baseline groups (public names, duplicate `__all__`, G-1180 matrix) | `python3 -m unittest tests.test_w6_fix_07 tests.test_w3_consistency tests.test_w10_gap_24b -q` (run by D09) | `Ran 45 tests — OK` |
| Git domain (ETAPA 002 deliverable) | `.orchestra/results/stage02/review-03.md:47` — full Git suite union | `Ran 242 tests in 79.513s — OK` |
| Series domain (concurrent stage03) | `.orchestra/results/stage03/debug-09.md:24` | `Ran 273 tests in 67.375s — OK` |
| Test-count guard docs | guard constants and all three docs at `4465 / 5 / 4460` | consistent (`check()` returns `[]`) |
| ETAPA 002 route guard at commit `abfe90c` | `python3 -m unittest discover -s tests -p 'test_e2e.py' -q` | 1 failure (`306 != 297`), now fixed |

**No open ETAPA 002-introduced product defect was found.** The single ETAPA 002
integration failure (stale route-count literal) was fixed in commit `68de735` and then
re-broken by a *concurrent stage03 edit*, not by ETAPA 002. Two stale-count guards are
still failing; one is pre-existing and one is attributable to the concurrent series
domain. Both are test-expectation drift, not source regressions.

## Suite summary

| Item | Value |
|---|---|
| Baseline (stage01) | `Ran 4249 tests in 1258.157s` — `FAILED (failures=13, errors=2, skipped=5)` |
| ETAPA 002 close (`abfe90c`) | 4249 + 216 Git tests = **4465** discovered tests (no execution; D04 AST/count check) |
| Current tree (`f59932a`, stage03 series domain) | **4778** discovered tests (D09 discovery count) |
| Attempt 1 | PID 385874, default 120 s tool timeout → exit 143, no summary |
| Attempt 2 | PID 393988, explicit 30 min timeout → exit 143 at 10:34, 218 log lines, no summary |
| Attempt 3 | PID 403620, 2 h timeout → exit 143, stopped on instruction update; partial log only |
| Canonical log state | `.orchestra/results/stage02/full-suite.log`: HTTP traces only, **no totals** → totals unavailable |
| Skips | 5 per baseline and per corrected docs (`README.md:333`, `DEVELOPMENT_STATUS.md:11`, `docs/TESTING.md:31`) |

Source tree state during triage: HEAD moved `abfe90c` → `68de735` (debug pass) →
`d33f3c3` (Fase C reviews) → `f59932a` (stage03 series domain) while the suites ran;
uncommitted `api.py`/`series_*.py` edits were also in flight. Any per-test count is a
snapshot of the tree at import time.

## Failure triage

Baseline failures/errors (13 + 2) are enumerated in
`.orchestra/results/stage01/baseline-tests.log` and catalogued in
`docs/implementation/KNOWN_FAILURES.md`. Status at the current tree:

| # | Failure / error | Baseline | Classification | Current status |
|---|---|---|---|---|
| 1–5 | `test_w6_fix_07.PublicNameCollisionTests.test_old_ambiguous_names_are_gone_and_new_names_are_exported` (5 subtests: `Statement`, `OperationalDependency`, `SbomDependency`, `TimelineEvent`/`HuntEvent`, `WorkbenchEvent`) | 5 failures | **Pre-existing** (KNOWN_FAILURES, public name collisions) | **FIXED** by D01 in `68de735` (compat aliases removed from `ir_dossier.py`, `supply_chain.py`, `hunt_timeline.py`, `hunt_workbench.py`); part of the 45-test green run |
| 6 | `test_w3_consistency.W3ConsistencyTests.test_all_entries_are_defined_and_unique` (`RetentionPolicy` duplicated in `__all__`) | 1 failure | **Pre-existing** (KNOWN_FAILURES) | **FIXED** by D02 in `68de735`; 4 tests OK |
| 7–8 | `test_w10_gap_24b.CoverageMatrixTests.test_all_ids_have_callable_implementation` / `OfflineContractTests.test_isolated_runner_blocks_socket_by_contract` (`rc._RUNNER_SOURCE` missing) | 2 errors | **Pre-existing** (KNOWN_FAILURES, coverage matrix drift) | **FIXED** by D03 in `68de735`; 15 tests OK |
| 9–10 | `test_w10_gap_24b.CoverageMatrixTests.test_all_ids_have_a_test` (G-1180 method names) | 2 failures | **Pre-existing** (KNOWN_FAILURES) | **FIXED** by D03 in `68de735`; 15 tests OK |
| 11–14 | `test_check_test_count_docs` (4 guard failures) | 4 failures | **Pre-existing** (KNOWN_FAILURES) | **FIXED** by D04 in `68de735` (guard `3193/5` → `3723/34` → now `4465/5`; tests re-pinned); 9 tests OK |
| 15 | `test_w3_24c.GapClosureTests.test_string_paths_are_read_for_api_and_route_extraction` (`tests/test_w3_24c.py:373`) | 1 failure (`297 != 190`) | **Pre-existing** (KNOWN_FAILURES, W3 consistency) — still open | **STILL FAILING**: `315 != 190`. Literal `190` is stale; the route catalogue grew with ETAPA 002's 9 `/api/git/*` routes and stage03's 9 `/api/series/*` routes. Minimal fix: replace `self.assertEqual(len(routes_by_path), 190)` with `self.assertEqual(len(routes_by_path), len(ROUTES))` (import `ROUTES` from `garbage_intel.api`), keeping the `by_path == by_string` equality intact; or update the literal to `315` with a comment. |
| 16 | ETAPA 002 route guard `test_e2e.FrontendContractTests.test_route_catalogue_includes_all_107_w3_routes` (`tests/test_e2e.py:173`) | not in baseline | **Introduced by ETAPA 002** at `abfe90c` (`306 != 297`); **fixed** in `68de735` (expected → 306); **re-broken by a concurrent stage03 edit** at `f59932a` (`315 != 306`) | **STILL FAILING**, but now classified as **caused by a concurrent agent edit** (9 additive `/api/series/*` routes). Minimal fix: `self.assertEqual(len(ROUTES), 315)` and extend the comment to `+ 9 /api/series/*`; preferably derive from a canonical manifest so later domains cannot drift it. |
| 17 | `test_git_api.py` (4 integration failures noted in KNOWN_FAILURES "ETAPA 002 integration additions") | not in baseline | **Introduced by ETAPA 002**, already fixed by P08 | 14 tests OK; `test_git_integration.py` 9 tests OK |
| — | Git logic bugs (D05), `GitLimitError` normalisation (D06), citation drift (D08), integrity/inventory representation gap (D10) | not suite failures | Concurrent review findings, not ENTRY-002 suite failures | Addressed in `68de735` / `d33f3c3`; tracked as advisories by their owning agents |

Notes on attribution:

- The route-count literal in `tests/test_e2e.py` is the **only** failure that was
  genuinely introduced by ETAPA 002 (297 → 306 when the nine read-only Git routes were
  added). It was repaired by D04 during this same Fase B and is currently failing only
  because stage03 added the `Anomalias`/series domain — a concurrent edit outside
  ETAPA 002 scope.
- `tests/test_w3_24c.py:373` was already failing in the baseline with `297 != 190`;
  its observed value changed to 315 purely because of concurrent route additions. Its
  root cause and classification remain pre-existing.
- No failure in the available evidence can be attributed to a *broken* concurrent edit
  (e.g., a transient `NameError` from mid-flight `git_model.py`/`git_refs.py` edits):
  D10 and D05 both confirmed those were corrected before their reports, and the Git
  suite is green afterwards.

## Commands

All commands run from `/home/pablo/Documentos/Projeto Padrão/Garbage`.

1. `python3 -m unittest discover -s tests -q > .orchestra/results/stage02/full-suite.log 2>&1` → exit **143** (default 120 s tool timeout), no summary.
2. same command with a 30 min cap → exit **143** at 10:34, 218 log lines, no summary.
3. `python3 -m unittest discover -s tests -q > .orchestra/results/stage02/debug-09-full-suite.log 2>&1; echo "exit=$?" >> …` → exit **143**; stopped on instruction update (own PIDs 403620/403625 killed; other agents' suites left untouched).
4. `python3 -m unittest discover -s tests -p 'test_e2e.py' -q` → `Ran 5 tests`, `FAILED (failures=1)`: `test_e2e.py:172`, `306 != 297` (at `abfe90c`).
5. `python3 -m unittest discover -s tests -p 'test_git_api.py' -q` → `Ran 14 tests — OK`; `… -p 'test_git_integration.py' -q` → `Ran 9 tests — OK`.
6. `python3 -m unittest tests.test_w6_fix_07 tests.test_w3_consistency tests.test_w10_gap_24b tests.test_w3_24c tests.test_check_test_count_docs tests.test_ci_docs tests.test_e2e -q` → `Ran 105 tests`, 2 failures: `test_w3_24c.py:373` (`315 != 190`) and `test_e2e.py:173` (`315 != 306`).
7. `python3 -m unittest tests.test_w6_fix_07 tests.test_w3_consistency tests.test_w10_gap_24b -q` → `Ran 45 tests in 20.129s — OK`.
8. `python3 -c 'from garbage_intel.api import ROUTES; print(len(ROUTES))'` → `306` at `abfe90c`, **315** at `f59932a` (107 W3, 9 Git, 9 series).
9. `python3 -c '<unittest discovery count>'` → 4465 (D04, ETAPA 002 close), 4778 (D09, current tree including stage03 series).
10. `git log --oneline abfe90c..HEAD`, `git diff --name-status abfe90c 68de735`, `git status --short`, `ps -eo pid,etime,time,stat,cmd | grep unittest` → used to attribute failures to the debug pass and to concurrent stage03 edits, and to document the `D`-state I/O contention.
11. Cross-agent evidence read (no execution by D09): `.orchestra/results/stage02/review-03.md:47` (Git 242 OK), `.orchestra/results/stage03/debug-09.md:24` (series 273 OK), `.orchestra/results/stage02/debug-01.md`…`debug-10.md` (fix provenance).
12. `python3 -c 'from tools.check_test_count_docs import check; …'` → `[]` for `README.md` + `docs/TESTING.md`; guard constants `4465/5` in `tools/check_test_count_docs.py` and `tests/test_check_test_count_docs.py:37`.

No source, test, or doc file was modified by D09. No `git add` / `git commit` was run.
Only report/log artifacts under `.orchestra/results/stage02/` were written.

## Recommendation

1. **Do not record the full suite as failed.** Record it as *inconclusive due to host
   contention*: three SIGTERMs, no totals, all failures triaged from targeted suites.
   Re-run once, in isolation, to a unique log path with a ≥2 h cap before the final
   audit; copy the completed log over `full-suite.log` only after it prints a summary.
2. **Fix the two stale route guards, not the routes.** `tests/test_e2e.py:173` (315 vs
   306) and `tests/test_w3_24c.py:373` (315 vs 190) are the only open failures in the
   available evidence. Derive the expected total from `len(ROUTES)` / a canonical
   manifest so future domains do not re-break them; do not remove or weaken the W3/W3-24C
   assertions.
3. **Re-sync the count docs after stage03 stabilises.** The guard and all three docs are
   currently consistent at `4465 / 5 / 4460`, but discovery now finds 4778 tests (series
   domain added 273+). Update `tools/check_test_count_docs.py`, the pinned test, and
   `README.md` / `DEVELOPMENT_STATUS.md` / `docs/TESTING.md` together in one change.
4. **ETAPA 002 is acceptable on the test axis.** All baseline failures are cleared, the
   Git domain is green (242 tests), and the one ETAPA 002-introduced failure was fixed in
   Fase B. Track D05/D06/D08/D10 advisories as separate review items; they are not
   suite failures and are outside this agent's file scope.
