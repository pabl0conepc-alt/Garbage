# Known baseline test failures (before ETAPA 002 changes)

Source: `.orchestra/results/stage01/baseline-tests.log` — 4,249 tests, 13 failures, 2 errors, 5 skipped.

These failures are pre-existing in the repository at branch `orchestration/tudo`
(they are not caused by the offline Git modules). They must be fixed before the
global final audit.

## Failure groups

| Group | Tests | Symptom | Likely cause |
|---|---|---|---|
| Public name collisions | `tests/test_w6_fix_07.py` (5 failures) | modules still expose ambiguous old names (`Statement`, `SbomDependency`, `OperationalDependency`, `TimelineEvent`/`HuntEvent`, `WorkbenchEvent`, `DossierStatement`) | incomplete rename in `garbage_intel/ir_dossier.py`, `supply_chain.py`, `hunt_timeline.py`, `hunt_workbench.py` |
| Duplicate `__all__` entry | `tests/test_w3_consistency.py` (1 failure) | `data_governance.__all__` contains duplicate `RetentionPolicy` | merge artefact |
| Coverage matrix drift | `tests/test_w10_gap_24b.py` (2 errors, 2 failures) | `G-1180` implementation symbol `rc._RUNNER_SOURCE` missing; declared test names `test_errors_and_network_are_contained` / `test_result_is_json_and_data_crosses_the_boundary` do not exist (actual: `test_errors_and_network_are_never_reached`) | w10 wave merge inconsistency |
| W3 consistency | `tests/test_w3_24c.py` (1 failure) | string paths read for API/route extraction mismatch | merge artefact |
| Test-count guard docs | `tests/test_check_test_count_docs.py` (4 failures) | README/DEVELOPMENT_STATUS test counts stale after waves 1–3 and ETAPA 002 | documentation counts not synchronised |

## Required action

Assign each group to a distinct debug agent in ETAPA 002 Fase B with an exclusive
file scope. Fix at source, never by weakening or deleting the tests. Re-run the
full suite and record the result in `docs/implementation/PROGRESS.md`.

## ETAPA 002 integration additions

- `tests/test_e2e.py` route-count guard expects 297 routes; the nine additive `/api/git/*` routes make it 306. Update the expected count to the current canonical total (do not remove routes).
- `tests/test_git_api.py` had 4 integration failures (duplicate route registration, Git-specific error code, reason-code mismatch); P08 is fixing them.
