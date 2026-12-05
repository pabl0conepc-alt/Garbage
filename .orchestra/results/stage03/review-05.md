# Reviewer R5 — ETAPA 003 (Fase C) → validation of the ETAPA 004 package plan

Scope reviewed (read-only): `.orchestra/input/stage04-packages.json`,
`docs/implementation/FEATURE_STATUS.json`,
`docs/implementation/MASTER_ROADMAP.md`,
`.orchestra/results/stage01/review-04.md`, stage02/stage03 package plans,
task/result artifacts and reviews, `garbage_intel/cti_export.py`,
`garbage_intel/cti_platforms.py`, `garbage_intel/modules/taxii.py`,
`garbage_intel/modules/attack.py`, `garbage_intel/api.py`, `garbage_intel/db.py`,
`web/index.html`, `web/app.js`, `tests/test_web_surface.py`,
`tests/test_ui_assets.py`, `tests/test_ui_wiring.py`,
`tests/test_api_routes_improvements.py` and the existing CTI tests. No file
other than this review was modified; no git staging command was run.

## Verdict

**Approve with corrections — 2 MAJOR and 4 MINOR findings. Do not dispatch until
corrections 1–3 are applied.** The plan is structurally sound and morally right:
the domain/capability identification is exact, file ownership is disjoint,
dependencies are acyclic and resolvable, and the live Git/series API and UI files
are exclusively owned by one CTI package each. The defects are mechanical
acceptance-criteria defects, not architectural ones, and all are fixed by
editing the staged JSON.

Confirmed points:

1. **Capability count and closure are exact.** `FEATURE_STATUS.json` (generated
   `2026-11-30T04:40:08+00:00`) contains exactly **33 open CTI rows**, matching
   `MASTER_ROADMAP.md` and `review-04.md`:
   - `STIX/TAXII` **11 open** (10 `partial` + 1 `planned` `comparar`);
     `inventariar` is already `existing`.
   - `MISP` **12 open** (9 `partial` + 3 `needs_research`:
     `indexar`, `inventariar`, `verificar integridade`).
   - `OpenCTI` **10 open** (8 `partial` + 2 `planned`: `comparar`, `explicar`);
     `exportar` and `gerar relatório` are already `existing`.
   The 12 verbs are mapped one-to-one onto the plan: P03 covers
   `inventariar`/`classificar`/`indexar`, P04 `comparar`/`detectar
   alterações`/`correlacionar`, P05 `validar`/`verificar integridade`, P06
   `explicar`/`exportar`/`gerar relatório`/`acompanhar`; P02 supplies the three
   readers, P07–P09 wire and test them, P10 records closure. Nothing is missing
   or double-counted, and the 3 already-existing rows remain as regression
   guards.

2. **File ownership is disjoint.** All 10 packages declare 28 distinct paths; a
   programmatic duplicate-owner check returned none. Sensitive shared files
   have exactly one owner each inside the stage: `garbage_intel/api.py` → P07
   only; `web/views-cti-bundle.js`, `web/index.html`, `web/app.js` → P08 only;
   `README.md`, `FEATURE_STATUS.json`, `MASTER_ROADMAP.md` → P10 only. No
   package touches `cti_export.py`, `cti_platforms.py`, `modules/taxii.py` or
   `modules/attack.py`, so the deliberately read-only TAXII adapter and the
   existing export/push paths are untouched.

3. **No conflict with the now-live Git/series API and UI.** Stage02 P08/P09 and
   stage03 P11/P12 are done; `/api/git/*` and `/api/series/*` routes,
   `views-git.js`/`views-series.js`, their `_STATIC_FILES` entries, script tags
   and `G.NAV` items are live. Stage04 P07/P08 are additive to those exact
   files: P07's criteria keep `db.SCHEMA_VERSION == 20` (asserted in
   `tests/test_git_api.py:134` and `tests/test_series_api.py:135,192`) and add
   one `_STATIC_FILES` entry; P08 asks for one script tag and one `G.NAV` item.
   The `/api/cti-bundle/*` prefix does not collide with any live route.

4. **Dependencies resolve.** `T001…T009` follow the established `T00N == P0N`
   convention (confirmed in `.orchestra/tasks/stage03-p*.md`); all 29 edges
   resolve to earlier packages in the same stage, so the graph is acyclic.
   P09 includes `T005` (integrity), the edge stage02 R5 had to add to the
   stage03 P09 draft — correct here. The `shared_contract` pins the model,
   bounds (`MAX_OBJECTS=20000`, `MAX_BYTES=10485760`, `MAX_NESTING=32`) and
   error types, making most P01–P06 criteria objectively checkable.

## Issues

1. **[MAJOR] P08 verifies the wrong test suite (line 125).**
   `tests.test_web_surface` tests the *web-surface network connector*
   (`tests/test_web_surface.py:52-113`: canonical URL, CSP, robots.txt, sitemap,
   manifest) and never reads `web/index.html` or `web/app.js`. The real UI
   wiring contract lives in `tests/test_ui_assets.py:19-47,49+` (script tags
   registered in `_STATIC_FILES`, nav entries complete, every file in `web/`
   registered) and `tests/test_ui_wiring.py:55-99` (on-disk/registry parity,
   complete view entries). This exact defect was flagged in
   `.orchestra/results/stage02/review-05.md:97-106` and corrected in the final
   stage03 P12; stage04 regressed to the stale wording. As written, an
   unregistered `views-cti-bundle.js` or a duplicate/incomplete `G.NAV` entry
   would still satisfy P08's gate.

2. **[MAJOR] P10's counts criterion is not objective and omits the target
   values (line 151).** `"total stays 732 and all counts consistent"` states no
   numbers. Recounting the live file gives `existing 207 / partial 348 / planned
   134 / needs_research 43` (sum 732). The plan closes 33 rows — 27 `partial`,
   3 `planned`, 3 `needs_research` — so the post-closure figures are
   **`existing 240 / partial 321 / planned 131 / needs_research 40`** (sum 732).
   Stage03 P14 used exact numbers precisely because the stage03 draft's stale
   counts summed to 731 (stage02 review-05 issue 1); without explicit values an
   implementer can write wrong counts and still claim they are "consistent".

3. **[MEDIUM] P10 does not require the roadmap header or retained-evidence
   updates.** P10 owns `docs/implementation/MASTER_ROADMAP.md`, whose section
   headers are `### MISP (12 open capabilities)` (line 319), `### OpenCTI (10
   open capabilities)` (line 401) and `### STIX/TAXII (11 open capabilities)`
   (line 470); all three must become `(0 open capabilities)` with their non-
   `existing` bullets removed. The criterion also lacks stage03 P14's guard
   that the 3 already-existing CTI rows keep their citations (STIX
   `inventariar`; OpenCTI `exportar` and `gerar relatório`).

4. **[MINOR] Static-registry ordering risk between P07 and P08.** P07 adds
   `views-cti-bundle.js` to `_STATIC_FILES` while P08 (which depends on T007)
   creates the file. `tests/test_api_routes_improvements.py:125-127` and
   `tests/test_ui_wiring.py:55-57` assert exact set equality between files on
   disk in `web/` and `api._STATIC_FILES`, so the full suite is red in the
   window between P07 and P08. Stage02/03 avoided this by landing API+UI in
   one commit; dispatch P07+P08 together or verify only the merged state.

5. **[MINOR] P07's criteria are less precise than the stage02/03 precedent.**
   It omits "existing body caps respected" (`api.py:190` sets `MAX_BODY_BYTES =
   1 MiB`, versus the shared contract's 10 MiB file bound); it does not name the
   gating module (there is no `cti-bundle` registry row — `cti-export` and
   `cti-exchange` are the candidates); and "disabled module yields
   `ModuleDisabledError`" names the internal exception rather than the
   observable HTTP 409 / `MODULE_DISABLED` contract (stage02 review-05 finding
   8). Also, the route list omits `classify` even though P03 implements and
   tests `classify_cti` (library closure is still valid).

6. **[MINOR] Cross-stage hot-file collision remains possible.** Stages 04–10
   all claim `api.py`, `web/index.html`, `web/app.js`, `README.md`,
   `FEATURE_STATUS.json` and `MASTER_ROADMAP.md`. Within stage04 ownership is
   exclusive, so this is safe only under strictly serial stage dispatch; the
   plan does not say so. ETAPA 002 and 003 are closed, so stage04 can proceed
   now, but stage05+ must not overlap it.

## Corrections

Apply to `.orchestra/input/stage04-packages.json` only; no source, docs or test
file needs pre-editing.

1. **P08, line 125** — replace the gate:

   ```
   "node --check web/views-cti-bundle.js passes and tests.test_ui_assets still passes",
   ```

   Optionally also require `tests.test_ui_wiring` and add a P08-exclusive test
   asserting exactly one `<script src="/views-cti-bundle.js" defer>` in
   `index.html` and one additive `G.NAV` item, so "one script tag / one G.NAV
   item" becomes executable (as proposed in stage02 review-05 correction 3).

2. **P10, line 151** — replace the criterion:

   ```
   "status counts become existing 240 / partial 321 / planned 131 / needs_research 40 with total 732 unchanged"
   ```

   Derivation: current `207/348/134/43` minus the 33 open CTI rows (27
   `partial`, 3 `planned`, 3 `needs_research`) moved to `existing`.

3. **P10, line 150** — extend the closure criterion:

   ```
   "all STIX/TAXII, MISP and OpenCTI open rows become existing with evidence citing exact new functions and tests; the 3 already-existing CTI rows keep their citations; MASTER_ROADMAP.md section headers become (0 open capabilities) for all three domains"
   ```

4. **P07, lines 112–114** — add "existing body caps respected", name the
   gating module explicitly, and reword the disabled-module clause to the HTTP
   409 / `MODULE_DISABLED` contract.

5. **Orchestrator** — record that stages 05–10 must not run concurrently with
   stage04 because of the shared `api.py`/web/status/doc hot files.

## Recommendation

Hold dispatch until corrections 1–3 are applied; they are the only conditions
that would make this plan fail its own acceptance gates. With those fixes,
stage04 is safe to run: the 33-row mapping, exclusive `api.py`/web ownership,
acyclic `T001`–`T009` dependencies and the pinned shared contract are all
correct. P08's verification must include
`python3 -m unittest tests.test_ui_assets tests.test_ui_wiring -v`, and P10
must verify counts by recounting the 732 capability objects and checking the
three roadmap headers. Run the full suite, `node --check web/*.js` and
`git diff --check` against the merged P07+P08 state, not after P07 alone.
