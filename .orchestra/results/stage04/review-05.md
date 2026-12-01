# Reviewer R5 — ETAPA 004 (Fase C) → validation of the ETAPA 005 package plan

Scope reviewed (read-only): `.orchestra/input/stage05-packages.json`,
`.orchestra/input/stage04-packages.json` (precedent),
`docs/implementation/FEATURE_STATUS.json`, `docs/implementation/MASTER_ROADMAP.md`,
`.orchestra/results/stage01/review-04.md`, `.orchestra/dag.md`, `.orchestra/history.md`,
`garbage_intel/api.py`, `garbage_intel/db.py`, `garbage_intel/network_packets.py`,
`garbage_intel/capture_review.py`, `web/index.html`, `web/app.js`,
`tests/test_ui_assets.py`, `tests/test_ui_wiring.py`, `tests/test_web_surface.py`,
`tests/test_git_api.py`, `tests/test_series_api.py` and the existing PCAP tests.
No file other than this review was modified; no git staging command was run.

## Verdict

**Approve with corrections — 2 MAJOR and 4 MINOR findings. Do not dispatch until
corrections 1–3 are applied.** The plan is structurally sound: the 12 open rows are
identified exactly, all 10 packages together close all 12 verbs, file ownership is
disjoint, dependencies are acyclic and resolvable under the established `T00N ==
P0N` convention, and the post-closure arithmetic is correct
(`252 / 321 / 119 / 0 / 40`, total 732). `garbage_intel/api.py` and the three web
hot files each have exactly one owner inside this stage.

Both MAJOR defects are the same two acceptance-criteria regressions that reviewer
R5 flagged on the stage04 draft (`.orchestra/results/stage03/review-05.md`, issues
1–2) and that stage04 later fixed; stage05 has reverted to the stale wording. They
are mechanical JSON edits, not architectural problems.

Confirmed points:

1. **Capability count and closure are exact.** `FEATURE_STATUS.json` (generated
   `2026-11-30T04:40:08+00:00`) declares
   `existing 240 / partial 321 / planned 131 / rejected 0 / needs_research 40`
   (sum 732), and a programmatic recount of all 732 capability objects matches
   those declarations exactly. There are exactly **12** `Inventário de serviços`
   rows and **all 12 are `planned`** (zero code): `acompanhar`, `classificar`,
   `comparar`, `correlacionar`, `detectar alterações`, `explicar`, `exportar`,
   `gerar relatório`, `indexar`, `inventariar`, `validar`, `verificar integridade`.
   `MASTER_ROADMAP.md:260` independently reads `### Inventário de serviços (12
   open capabilities)` with the same 12 bullets. The verb→package mapping is
   complete and non-overlapping:

   | Verb (row) | Closing package | Function named in criteria |
   |---|---|---|
   | inventariar | P03 | `inventory_nmap` |
   | classificar | P03 | `classify_nmap` |
   | indexar | P03 | `index_nmap` |
   | comparar | P04 | `compare_nmap` |
   | detectar alterações | P04 | `detect_nmap_changes` |
   | correlacionar | P04 | `correlate_nmap` |
   | validar | P05 | `validate_nmap` |
   | verificar integridade | P05 | `verify_nmap_integrity` |
   | explicar | P06 | `explain_nmap` |
   | exportar | P06 | `export_nmap` |
   | gerar relatório | P06 | `nmap_report_sections` |
   | acompanhar | P06 | `track_nmap` |

   P01/P02 provide the shared model and bounded reader; P07/P08 wire API/UI;
   P09 is the end-to-end negative suite; P10 records closure. The 10 packages
   therefore close exactly the 12 rows — no row is orphaned or double-counted.

2. **File ownership is disjoint.** All 10 packages declare 26 distinct paths; a
   duplicate-owner check returned none. Sensitive shared files have one owner
   each: `garbage_intel/api.py` → P07 only; `web/views-nmap.js`, `web/index.html`,
   `web/app.js` → P08 only; `README.md`, `docs/implementation/FEATURE_STATUS.json`,
   `docs/implementation/MASTER_ROADMAP.md` → P10 only. No package touches
   `garbage_intel/network_packets.py` or `garbage_intel/capture_review.py`: both
   are passive PCAP/log readers with no Nmap XML parsing, so there is no overlap
   with the proposed `nmap_model.py`/`nmap_reader.py`/`nmap_inventory.py` files
   and no conflict with their existing tests.

3. **Dependencies resolve and are acyclic.** `T001…T009` follow the per-stage
   `T00N == P0N` convention (confirmed in `.orchestra/dag.md`, `.orchestra/history.md`
   and the stage04 task artifacts — T-numbers reset each stage). All 22 edges
   point to earlier packages in this same stage: P02←P01; P03/P04/P05←P01,P02;
   P06←P03,P04,P05; P07←P03,P04,P05,P06; P08←P07; P09←P03…P07; P10←P01…P09.
   No cycle, no forward or external reference. The `shared_contract` pins the
   module, bounds (`MAX_HOSTS=20000`, `MAX_BYTES=10485760`, `MAX_ELEMENTS=200000`),
   error types and the `Result` shape, which makes P01–P06 gateable.

4. **Post-closure arithmetic is correct, but P10 does not say so explicitly.**
   Because all 12 closed rows are currently `planned`, the correct target is
   `existing 240+12 = 252`, `partial 321` (unchanged), `planned 131−12 = 119`,
   `rejected 0`, `needs_research 40`, total `252+321+119+0+40 = 732`. This is the
   exact target the reviewer brief requires; the plan's P10 criterion states only
   "total stays 732 and all counts consistent" (see issue 2).

5. **API/web hot files are exclusively owned.** P07 is the only package editing
   `api.py`; P08 is the only one editing `web/index.html` and `web/app.js`. The
   `/api/nmap/*` prefix does not collide with the live `/api/git/*`, `/api/series/*`
   or `/api/cti-bundle/*` routes. `db.SCHEMA_VERSION` stays 20 (asserted in
   `tests/test_git_api.py:134` and `tests/test_series_api.py:135,192`). Stage04 is
   fully `done` in `.orchestra/dag.md`, so stage05 can start serially.

## Issues

1. **[MAJOR] P08 verifies the wrong test suite (line 123).**
   `"node --check web/views-nmap.js passes and tests.test_web_surface still passes"`.
   `tests/test_web_surface.py:52-113` is the *web-surface network connector* test
   (canonical URL, social meta, CSP, robots.txt, sitemap, manifest) and never
   reads `web/index.html`, `web/app.js` or `api._STATIC_FILES`. The actual UI
   wiring contract is in `tests/test_ui_assets.py:19-47,49-63,88-94,123-132`
   (script tags registered in `_STATIC_FILES`, complete nav entries, no HTML
   injection sinks, every file in `web/` registered) and `tests/test_ui_wiring.py:55-89`
   (exact on-disk/registry set equality, unique ordered `<script src="…" defer>`
   tags). With the current gate, an unregistered `views-nmap.js`, a duplicate or
   incomplete `G.NAV` item, or an `innerHTML` sink would still let P08 "pass".
   Stage04's final P08 uses `tests.test_ui_assets`; stage05 regressed.

2. **[MAJOR] P10's counts criterion is not objective and omits the target values
   (line 149).** `"total stays 732 and all counts consistent"` states no numbers.
   After closing the 12 `planned` rows the required figures are
   **`existing 252 / partial 321 / planned 119 / rejected 0 / needs_research 40`,
   total 732**. The stage04 precedent (`.orchestra/input/stage04-packages.json`,
   P10 line 227) explicitly enumerates its targets precisely because an earlier
   draft's stale counts summed to 731; without explicit values an implementer can
   write wrong counts and still claim they are "consistent".

3. **[MEDIUM] P10 does not require the roadmap header update.** P10 owns
   `docs/implementation/MASTER_ROADMAP.md`, whose header at line 260 is
   `### Inventário de serviços (12 open capabilities)` followed by 12 `[planned]`
   bullets. All must become `(0 open capabilities)` with every non-`existing`
   bullet removed. Stage04 P10 carried the analogous "roadmap headers … show 0
   open capabilities" clause; stage05 dropped it. (Unlike stage04 there are no
   already-existing rows in this domain to preserve, so no retained-citation
   guard is needed here.)

4. **[MINOR] P07/P08 static-registry ordering risk.** P07 owns `api.py` and must
   add `views-nmap.js` to `_STATIC_FILES` (stage04 P07 made the analogous edit),
   while P08 (depends on `T007`) creates that file. `tests/test_ui_wiring.py:57`
   asserts exact set equality between files on disk in `web/` and
   `api._STATIC_FILES`, and `tests/test_ui_assets.py:123-132` does the same, so
   the full suite is red in the window between P07 and P08. Dispatch them
   together or verify only the merged state.

5. **[MINOR] P07's criteria are less precise than the stage02–04 precedent.**
   They do not name a gating module (there is no `nmap` registry row in
   `garbage_intel/db.py`), and "disabled module yields `ModuleDisabledError`"
   names the internal exception instead of the observable HTTP 409 /
   `MODULE_DISABLED` contract. They also omit "existing body caps respected"
   (`api.py:193` sets `MAX_BODY_BYTES = 1 MiB`, below the shared contract's
   10 MiB bound), and the route list omits `classify` even though P03 implements
   and tests `classify_nmap` — library-only closure is still valid, but the API
   surface would be incomplete.

6. **[MINOR] Cross-stage hot-file collision remains possible.** Stages 05–10 all
   claim `api.py`, `web/index.html`, `web/app.js`, `README.md`, `FEATURE_STATUS.json`
   and `MASTER_ROADMAP.md`. Ownership is exclusive within stage05, so this is safe
   only under strictly serial stage dispatch; the plan does not say so. Stage04 is
   closed, so stage05 can proceed now, but stage06+ must not overlap it.

## Corrections

Apply to `.orchestra/input/stage05-packages.json` only; no source, docs or test
file needs pre-editing.

1. **P08, line 123** — replace the gate with:

   ```
   "node --check web/views-nmap.js passes and tests.test_ui_assets still passes",
   ```

   Optionally also require `tests.test_ui_wiring` and add a P08-exclusive test
   asserting exactly one `<script src="/views-nmap.js" defer>` in `index.html`
   and one additive `G.NAV` item, so "one script tag / one G.NAV item" becomes
   executable.

2. **P10, line 149** — replace the criterion with:

   ```
   "status counts become existing 252 / partial 321 / planned 119 / rejected 0 / needs_research 40 with total 732 unchanged"
   ```

   Derivation: 12 currently-`planned` rows moved to `existing`; `partial` and
   `needs_research` unchanged.

3. **P10, line 148** — extend the closure criterion:

   ```
   "all 12 'Inventário de serviços' rows become existing with evidence citing exact new functions and tests; MASTER_ROADMAP.md 'Inventário de serviços' header becomes (0 open capabilities) and its 12 non-existing bullets are removed"
   ```

4. **P07, lines 110–112** — add "existing body caps respected", name the gating
   module explicitly, reword the disabled-module clause to the HTTP 409 /
   `MODULE_DISABLED` contract, and include the `classify` route.

5. **Orchestrator** — dispatch P07+P08 together (issue 4), and record that
   stages 06–10 must not run concurrently with stage05 because of the shared
   `api.py`/web/status/doc hot files.

## Recommendation

Hold dispatch until corrections 1–3 are applied; they are the only conditions that
would let this plan fail its own acceptance gates. With those fixes, stage05 is
safe to run: the 12-row mapping, exclusive `api.py`/web ownership, acyclic
`T001`–`T009` dependencies and pinned shared contract are all correct and the
post-closure counts are arithmetically right.

P08's verification must include `python3 -m unittest tests.test_ui_assets
tests.test_ui_wiring -v` (not `tests.test_web_surface`), and P10 must verify the
counts by recounting all 732 capability objects and checking that
`MASTER_ROADMAP.md` reports 0 open capabilities for `Inventário de serviços`.
Run the full suite, `node --check web/*.js`, `json.tool` on `FEATURE_STATUS.json`
and `git diff --check` against the merged P07+P08 state, not after P07 alone.
