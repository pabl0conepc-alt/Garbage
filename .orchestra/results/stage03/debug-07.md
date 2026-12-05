# D07 — ETAPA 003 series integration/negative matrix: adversarial audit and fix

Audit agent: D07 (Fase B). Exclusive edit scope: `tests/test_series_integration.py`
only. No other project file was edited; no `git add`/`git commit` was run.

## Verdict

**PASS after hardening — 10/10 tests green.** The flow genuinely composes all
nine capabilities and every negative fails closed, but the suite contained one
silent-skip path, one tautological containment assertion, and several weak
assertions that could not detect real regressions. All were strengthened, none
weakened.

## What was verified

| Check | Result | Evidence |
| --- | --- | --- |
| Nine capabilities composed end-to-end | PASS | `_flow()` steps 2-10: inventory, index, validation, seal/verify, classify, explain, export, report, watch; step 1 exercises the shared coercion/canonical primitives they all rely on. |
| Documented input shapes at the boundary | PASS | Coercion compared across list, `{"events": ...}`, JSON text and UTF-8 bytes; canonical form and `series_id` compared under record reversal; caller input checked against `copy.deepcopy`. |
| Negatives fail closed | PASS | Tamper (edit/reorder/delete/declared-digest), malformed/oversized/out-of-root index, oversized events, unknown fields at source/report/export/annotation/HTTP boundaries, disabled analytics module, provenance/identity fusion, socket use. |
| No network/subprocess/execution | PASS | Source scan of all 10 `series_*` modules plus a socket guard around both end-to-end tests; a canary now proves the guard is armed. |
| Writes confined to caller-supplied directory | PASS (after fix) | Exact expected file set inside the workspace; a sibling directory and the container root are asserted empty. |

## Defects found and fixed (all strengthening)

1. **D07-01 — Silent skip of the whole HTTP negative (HIGH).**
   `NegativeTests.test_api_unknown_fields_and_disabled_module_fail_closed` was
   wrapped in `@unittest.skipUnless(_series_api_routes_present(), ...)`. The
   predicate read `api.py` source text and grepped for the literal
   `/api/series/`. If routes were moved, split across lines or registered from
   another module, the entire HTTP negative would vanish while the suite still
   reported "OK" — a false positive coupled to source layout. P11 is integrated
   (`api.ROUTES` registers all nine handlers), so the skip is obsolete.
   Fix: removed the decorator; route presence is now asserted inside the test
   against the live `api.ROUTES` table via `_registered_series_api_handlers()`,
   and the stale module docstring was corrected.

2. **D07-02 — Tautological containment assertion (HIGH).**
   `test_every_file_write_is_inside_a_temporary_directory` iterated
   `Path(tmp).rglob("*")` and asserted `path.is_relative_to(tmp)`. Every path
   returned by `rglob` on `tmp` is by construction relative to `tmp`, so the
   loop could never fail — a write into the process CWD would pass unnoticed.
   Fix: use a container with a `workspace/` and a sibling `outside/`; assert the
   exact JSON file set inside the workspace, assert `outside` stays empty and
   the container root gains no files, and assert `write_index` returns the exact
   scoped path. Also pinned `now=` so the watch write no longer depends on the
   wall clock.

3. **D07-03 — Socket guard never proved it was armed (MEDIUM).**
   The guard patched four callables and then ran a flow that never calls them;
   a broken patch would still pass. Fix: added in-guard canaries asserting that
   `socket.socket()` and `urllib.request.urlopen(...)` both raise
   `AssertionError` before the flow runs.

4. **D07-04 — Weak index-limit assertion (MEDIUM).**
   `assertLessEqual(len(queried.value), 3)` would pass even if the limit were
   ignored, since the fixture has eight distinct index series (payloads differ
   by `raw`). Fix: assert the fixture has eight series, that exactly three are
   returned, and that `totals['matched'] == 8` / `totals['returned'] == 3`.

5. **D07-05 — Weak/ambiguous negative assertions (LOW-MEDIUM).**
   - Oversized index accepted either `ValidationError` or `SeriesLimitError`
     and checked nothing else; now requires `SeriesLimitError` and asserts
     `kind='index_bytes'`, `value=MAX+1`, `limit=MAX`.
   - Oversized events only checked two `truncated` flags; now also asserts
     exact coerced/inventory counts and `truncated_events == 1`.
   - `check_limits(series=...)` and `coerce_events(123)` had bare exception
     checks; now assert `kind='series'` / `value` and the TypeError message.
   - Unknown-field checks used bare `assertRaises`; now `assertRaisesRegex`
     confirms the offending token is named (`unknown_section`, `xml`,
     `not-a-known-category`, `must stay inside`).
   - Seal negatives now assert `first_mismatch_index` for reorder (0), delete
     (last index) and declared-digest mismatch (`None`).
   - HTTP probes only checked `modules` was non-empty; now require exactly
     `['analytics']`, and a nested `schema` field rejects an unknown key too.
   - Provenance-fusion checks now also reject the bare username `alice` in
     explanation and report text (policy note words such as `username`/`author`
     are intentionally *not* treated as leaks — they appear in method notes).

## Commands

All run from `/home/pablo/Documentos/Projeto Padrão/Garbage`.

1. Baseline: `python3 -m unittest tests.test_series_integration -v` → 10 tests,
   OK (API test already executed because routes are present; skip was latent).
2. Behaviour probes (read-only, temp files only) to confirm the fixture really
   produces 8 index series vs 1 catalog series, exact watch change counts, the
   concrete exception types/messages, and that `api.ROUTES` holds all nine
   series handlers.
3. Final: `python3 -m unittest tests.test_series_integration -q` →
   `Ran 10 tests ... OK`.
4. Syntax: `python3 -m py_compile tests/test_series_integration.py` → OK.
5. Mutation checks (in-memory `unittest.mock`, no file edits): removing series
   routes from `api.ROUTES`, making `query_series_index` ignore `limit`, and
   making `write_index` escape the caller directory each made the corresponding
   strengthened test fail — i.e. `mutated route table caught: True`,
   `mutated limit caught: True`, `mutated containment caught: True`.

## Recommendation

Keep the suite as a permanent CI guard. If the series HTTP surface is ever
reorganised, update `_SERIES_API_HANDLERS` / `_registered_series_api_handlers()`
deliberately: the test now fails hard instead of silently skipping.
