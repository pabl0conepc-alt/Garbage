# Reviewer R5 — Stage 02 (Fase C) → validation of ETAPA 003 package plan

Scope reviewed (read-only): `.orchestra/input/stage03-packages.json`,
`.orchestra/results/stage01/review-05.md`, `docs/implementation/FEATURE_STATUS.json`,
`docs/implementation/MASTER_ROADMAP.md`, `DEVELOPMENT_STATUS.md`,
`garbage_intel/temporal_hunt.py`, `garbage_intel/monitoring.py`,
`garbage_intel/api.py`, `garbage_intel/errors.py`, `web/app.js`,
`web/index.html`, `tests/test_w3_19b.py`, `tests/test_web_surface.py`,
`tests/test_ui_assets.py`, `tests/test_ui_wiring.py`, the other staged
`stage*-packages.json` files and stage results. No file other than this review
was modified; no git command was run.

## Verdict

**Not ready to dispatch as written — 4 corrections are required (1 blocker,
2 major, 1 medium); the remaining findings are clarity fixes.** The plan is
structurally sound and morally right: the domain, the 9 open capabilities, the
14-package split and the exclusive file owners are correct, and the work really
is glue over tested stdlib primitives. The defects are factual/mechanical, not
architectural, and all are fixable by editing the staged JSON plus the source
review.

Confirmed points:

1. **Capability identification is correct.** `FEATURE_STATUS.json` (generated
   `2026-11-30T04:40:08+00:00`) contains exactly 12 `Anomalias` rows: 8
   `partial` + 1 `planned` (`classificar`) open, and 3 `existing` (`comparar`,
   `correlacionar`, `detectar alterações`) to be kept as regression guards.
   This matches `MASTER_ROADMAP.md:23-32` and review-05.md. The 9 open rows map
   one-to-one to P02–P10: inventariar→P02, indexar→P03, validar→P04,
   verificar integridade→P05, classificar→P06, explicar→P07, exportar→P08,
   gerar relatório→P09, acompanhar→P10. Nothing is missing or double-counted.

2. **The gaps are glue over existing stdlib primitives.** Verified in code:
   `temporal_hunt.py` has `_MAX_EVENTS = 20_000` (line 62),
   `detect_frequency_shifts` (543), `compare_task_periodicity` (622),
   `compare_timelines` (1067), `import_plaso_timeline` (1045),
   `import_timesketch_results` (1159), `record_parser_versions` (1282),
   `annotate_event` (1313), `review_timezone_divergence` (1351),
   `detect_event_duplicates` (1410), `group_by_temporal_signature` (1459); all
   are stdlib-only, deterministic, non-network, no-person, dict-returning with
   `issues`/`notes`/`totals`, and are tested by `tests/test_w3_19b.py` (24
   `def test_` cases). `monitoring.py` has `create_monitor` (146) and
   `run_monitor` (262) for cadence/diff semantics. `api.py` already provides
   `_reject_unknown`, `_STATIC_FILES`, `ModuleDisabledError` handling (1362)
   and `self._module("analytics")` gating (2696). `errors.py` provides
   `ValidationError` (51) and `ModuleDisabledError` (92). `web/app.js` filters
   nav items by `moduleEnabled(item.module)` (1689), and `web/index.html`
   registers one script per view. So P01–P10 add composition, bounds and
   serialisation; no new dependency, parser, DB migration or external data is
   needed.

3. **File ownership is disjoint inside the stage.** All 14 packages declare 40
   distinct paths; a programmatic duplicate-owner check returned none. The
   sensitive shared files have exactly one owner each in this stage:
   `garbage_intel/api.py` → P11 only; `web/views-series.js`, `web/index.html`,
   `web/app.js` → P12 only; `README.md`, `FEATURE_STATUS.json`,
   `MASTER_ROADMAP.md` → P14 only.

4. **Dependency edges are internally consistent and acyclic.** All 55
   `depends_on` entries resolve to `T001`–`T013`, which follow the existing
   convention `T00N == P0N` used by `stage02-packages.json`. P11 depends on all
   nine capability modules T002–T010, P13 on T002–T011, P14 on T001–T013;
   the wave summary in review-05.md (7 waves) remains valid once P09 adds
   T005.

5. **No package is too large to dispatch.** P11 (9 additive routes in one hot
   file), P12 (3 web files) and P14 (4 doc/status files) are the heaviest, but
   each is bounded, additive and single-owner, with one named verification
   command. None smuggles in a scheduler thread, webhook, DB migration,
   third-party classifier or people data — the deferred list in review-05.md
   is respected.

## Issues

1. **[BLOCKER] P14 status counts are stale and internally impossible.**
   `stage03-packages.json:193` requires `existing 190 / partial 351 / planned
   147 / needs_research 43`. Those numbers sum to **731**, not the stated
   "total 732". They were inherited from review-05.md:256-257, which used a
   pre-correction baseline (181/360/148/43 at 04:33:57Z). The current
   `FEATURE_STATUS.json:45-51` — regenerated at 04:40:08Z after 20 debug
   corrections, 7 R3 downgrades and the ETAPA 002 Git closure — is
   `existing 198 / partial 356 / planned 135 / needs_research 43`
   (verified by counting the 732 capability objects). Moving the 9 open
   Anomalias rows to `existing` yields **existing 207 / partial 348 / planned
   134 / needs_research 43** (sum 732, verified by simulation). If dispatched
   as-is, P14 will fail its own acceptance gate or write wrong counts into the
   audit artifact.

2. **[MAJOR] P09 is missing the T005 dependency.** `stage03-packages.json:122`
   lists `T001, T002, T004, T006, T007, T008`, but the objective (line 120)
   and criterion (line 125) require an **integrity** section, whose owner is
   P05/T005 (`series_integrity.py`). An implementer starting P09 at wave 4
   could not import the finished module if T005 were delayed; the omission is
   copied verbatim from review-05.md WP-09 (line 199).

3. **[MAJOR] P12's verification does not test the UI wiring.**
   `stage03-packages.json:166` requires `tests.test_web_surface` to pass, but
   that file (`tests/test_web_surface.py:52-113`) tests the `web-surface`
   *network connector* (CSP, robots.txt, sitemap, manifest) and never reads
   `web/index.html` or `web/app.js`. The actual UI-wiring contract lives in
   `tests/test_ui_assets.py:19-47` (index.html scripts must be registered in
   `_STATIC_FILES`; nav entries must be complete; every file in `web/` must be
   registered) and `tests/test_ui_wiring.py:55-99`. Without adding
   `tests.test_ui_assets`, a broken nav entry or an unregistered
   `views-series.js` would pass P12's stated gate.

4. **[MEDIUM] No `shared_contract` block, so several criteria are not
   objectively checkable.** `stage02-packages.json:5-21` pins a shared model,
   constants and rules; `stage03-packages.json` has none. Consequently:
   - P08:113 says "exceeding **the cap** sets `truncated=True`" — no value.
   - P03:44 says `write_index` "refuses paths outside **the caller
     directory**" — no base path defined.
   - P11:152 requires "only **documented fields**" — no doc/field list.
   - P03/P08/P09 say `ValidationError`, but `errors.py:51`,
     `git_model.py:83` and `git_inventory.py:70` each define a different class
     of that name.
   - review-05.md:59 lists `MAX_EVENTS`, `MAX_SERIES`, `MAX_TEXT`,
     `MAX_INDEX_BYTES`; only `MAX_EVENTS` actually propagates into the staged
     criteria (P01/P04 at 20 000). Ten modules written in parallel can drift
   on record shape, reason codes and bounds.

5. **[MINOR] `T00N` identifiers are implicit.** The JSON contains no mapping
   from `T001…T013` to `P01…P13`; reviewers and implementers must infer it
   from stage02. All edges are valid under that convention, but it should be
   stated in the artifact.

6. **[MINOR] Cross-stage hot-file collisions are possible if stages overlap.**
   Every staged plan (stage02–stage10) claims `api.py`, `web/index.html`,
   `web/app.js`, `README.md`, `FEATURE_STATUS.json` and `MASTER_ROADMAP.md`.
   Within stage03 ownership is exclusive, so this is safe **only** under
   strictly serial stage dispatch; the plan does not say so. ETAPA 002 (Git)
   is closed (`MASTER_ROADMAP.md:675-681`), so stage03 can proceed now, but
   stage04+ must not run concurrently.

7. **[MINOR] review-05.md's Definition-of-Done baseline is stale.**
   Lines 271-277 assert "baseline 3723 / 34 skips" and "total tests ≥ 3823",
   while `DEVELOPMENT_STATUS.md:11` reports **4465 tests, 5 skipped** and
   `.orchestra/results/stage01/baseline-tests.log` reports 4249 tests with 5
   skips (plus pre-existing failures). `DEVELOPMENT_STATUS.md` is at the repo
   root, not under `docs/implementation/`. If the DoD is carried into
   dispatch, these thresholds must be refreshed; they do not appear in the
   staged JSON itself.

8. **[MINOR] P11's disabled-module criterion describes an internal exception,
   not an observable result.** `api.py:1362` converts `ModuleDisabledError`
   into HTTP 409 / `MODULE_DISABLED` (as asserted in
   `tests/test_ui_wiring.py:205-211`). "disabled analytics yields
   ModuleDisabledError" should be reworded to the HTTP contract.

## Corrections

Apply to `.orchestra/input/stage03-packages.json` (and mirror in the source
review where noted):

1. **P14, line 193 — replace the counts criterion** with:

   ```
   "status counts become existing 207 / partial 348 / planned 134 / needs_research 43 (total 732 unchanged)"
   ```

   Derivation: current 198/356/135/43 + 9 Anomalias rows moved from
   partial/planned to existing. Also update `review-05.md:256-257` and, if the
   DoD is reused, its test thresholds (finding 7) to the current
   `DEVELOPMENT_STATUS.md` figures.

2. **P09, line 122 — add `T005`:**

   ```
   "depends_on": ["T001", "T002", "T004", "T005", "T006", "T007", "T008"],
   ```

   Mirror in `review-05.md:199` (WP-09 dependencies). Wave membership is
   unchanged: T005 lands in wave 2, P09 in wave 4.

3. **P12, lines 166 and 168 — replace the verification** (keep `node --check`):

   ```
   "node --check web/views-series.js passes and tests.test_ui_assets still passes",
   ...
   Verification: "node --check web/views-series.js && python3 -m unittest tests.test_ui_assets -v"
   ```

   Optionally give P12 its own `tests/test_series_ui.py` (still exclusive to
   P12) asserting exactly one new `<script src="/views-series.js" defer>` in
   `index.html` and one `{ view: "series", ..., module: "analytics" }` item in
   `G.NAV`, so the "exactly one" clauses become executable.

4. **Add a top-level `shared_contract` object** (as in
   `stage02-packages.json`), placed after `"source_plan"`:

   ```json
   "shared_contract": {
     "module": "garbage_intel/series_common.py",
     "api": [
       "MAX_EVENTS=20000, MAX_SERIES=500, MAX_INDEX_BYTES=10485760, MAX_EXPORT_ITEMS=2000, MAX_HISTORY=50, MAX_DIFF=500, MAX_TEXT=240",
       "Canonical event = deterministic JSON (sort_keys=True) with provenance kept separate; Result = valid, issues, notes, totals, as_dict()",
       "ValidationError is the class from garbage_intel/errors.py; malformed data -> issues, invalid argument types -> TypeError/ValueError",
       "T00N in depends_on means package P0N (T001=P01 ... T013=P13)"
     ],
     "rules": [
       "stdlib only, offline, no network, no exec, no device, no people/username fields",
       "deterministic ordering, no input mutation (assert with copy.deepcopy)",
       "index/watch state only at explicit operator-supplied paths; no DB or schema change (version 20)",
       "stages dispatch strictly serially; api.py, web/*, README.md and status artifacts have one owner per stage"
     ]
   }
   ```

   The concrete value `MAX_EXPORT_ITEMS=2000` is a proposal; any fixed value
   is acceptable provided it is named in `shared_contract`, implemented in
   `series_common.py`, documented in `docs/SERIES_EXPORT.md` and asserted in
   `tests/test_series_export.py`. Pin `ValidationError` to `errors.py` so P03,
   P08 and P09 raise one class.

5. **P11, line 153 — reword the gate** to "disabled `analytics` returns HTTP
   409 `MODULE_DISABLED` through the existing handler path" and add
   `tests.test_ui_assets` to P11's verification as a cheap guard that the new
   static-file entry does not break asset registration.

6. **No change needed** to P01–P08, P10, P13: their criteria are already
   executable (`python3 -m unittest tests.test_series_* -v`), bounds are
   numeric where stated (20 000, 10 MiB, 50, 500), and the socket guard /
   `TemporaryDirectory` constraints are concrete.

## Recommendation

**Hold dispatch until corrections 1–4 are applied, then dispatch stage03 as
written (7 waves, one package per wave group, strictly after ETAPA 002).**
Corrections 5–8 should be folded in at the same time but do not block a wave-1
start once 1–4 are fixed. With those edits the plan closes exactly the 9 open
Anomalias capabilities, keeps the 3 existing ones untouched, preserves schema
version 20 and the `analytics` gate, and every acceptance criterion is either a
named unittest command, a static file assertion or an exact count. Re-review is
not required for corrections that only change the strings and edges listed
above; a quick JSON re-parse plus the duplicate-owner/dependency script is
sufficient.
