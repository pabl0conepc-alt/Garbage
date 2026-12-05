# ETAPA 004 (Fase B) — debug agent D10 — dependency / import / architecture regression audit

Agent: D10. Scope (read-only): `garbage_intel/cti_bundle_*.py` (6 modules), their import
graph, `garbage_intel/db.py`, `garbage_intel/api.py` route/static wiring, `web/*.js`,
`tests/`. **No project file was modified; no `git add`/`git commit` was run.** The only file
written by this agent is this report (`compileall` populated gitignored `__pycache__`
directories as a side effect of the prescribed check).

Concurrency caveat: other Fase B agents were editing `cti_bundle_inventory.py`,
`cti_bundle_model.py`, `cti_bundle_reader.py`, `cti_bundle_reporting.py`,
`tests/test_cti_bundle_integration.py` and the status docs while this audit ran. Every
check below was re-executed against the in-flight working tree after those edits landed;
the results are for the tree as of this report, not only for the clean `a8ff87a` baseline.

## Verdict

**PASS — no dependency, import or architecture regressions detected in ETAPA 004.**

| Check | Result |
| --- | --- |
| `python3 -m compileall -q garbage_intel tests` | **PASS**, exit `0` |
| `for f in web/*.js; do node --check "$f"; done` (43 files) | **PASS**, exit `0`, no file reported |
| `git diff --check` | **PASS**, exit `0` |
| AST audit: stdlib-only imports in CTI bundle modules | **PASS** |
| No `db.py` import in CTI bundle modules | **PASS** |
| No third-party / network / subprocess / shell imports or calls | **PASS** |
| All 6 modules importable in one process; cross-module verbs exercised | **PASS** (26/26 probes) |
| CTI intra-package import graph acyclic | **PASS** |
| `SCHEMA_VERSION == 20`, 20 migrations, no migration added | **PASS** |
| 324 routes, unique names, 9 CTI handlers resolve | **PASS** |
| `_STATIC_FILES` parity with `web/` on disk | **PASS** (56/56) |
| Targeted regression tests (34) | **PASS** |

## Checks

### 1. Syntax / whitespace (prescribed commands)

All three commands were run from the repository root, before and again after the
concurrent edits: `compileall -q` exit `0`; `node --check` over all 43 top-level
`web/*.js` files exit `0` with no failure line; `git diff --check` exit `0`.

### 2. AST audit of `garbage_intel/cti_bundle_{compare,integrity,inventory,model,reader,reporting}.py`

- Absolute imports are exclusively stdlib: `__future__`, `copy`, `csv`, `hashlib`, `html`,
  `json`, `math`, `os`, `re`, `stat`, `tempfile`, `uuid`, `collections`, `collections.abc`,
  `dataclasses`, `datetime`, `io`, `itertools`, `pathlib`, `typing`.
- Relative imports resolve only to the four in-domain siblings `errors`,
  `cti_bundle_model`, `cti_bundle_reader` (plus intra-domain type aliases). **No `db`,
  `store`, `sqlite3`, `api`, `workspace` or any other persistence module is imported.**
- No `socket`, `urllib`, `http`, `requests`, `httpx`, `subprocess`, `multiprocessing`,
  `pty`, `eval`, `exec` or shell-call usage.
- One `__import__` exists in `cti_bundle_reporting.py:161` inside `_optional_import()`; all
  three call sites pass literal sibling names (`garbage_intel.cti_bundle_inventory`,
  `...cti_bundle_compare`, `...cti_bundle_integrity`) with an explicit `fromlist`. It is a
  bounded intra-package import, not an external dependency or code execution.
- The only other CTI-named modules, `cti_export.py` and `cti_platforms.py`, do import `db`
  (and `store`) by design for persisted investigations/connectors, **but they are legacy
  modules from earlier waves and are byte-identical to the stage03 baseline** (no diff in
  `a8ff87a`, no working-tree diff). They are therefore not a stage04 regression.

### 3. One-process cross-module contract proof

All six `cti_bundle_*.py` modules were imported in a single interpreter (no subprocess)
and exercised on a minimal in-memory STIX 2.1-shaped bundle (one indicator, no files
written, no socket opened). 26/26 probes passed:

- model: `coerce_bundle` (mapping/JSON), `stable_id` key-order invariance, `validate_bundle`;
- reader: `detect_format`, `read_bundle`;
- inventory: `inventory_cti`, `classify_cti`, `index_cti`, `query_cti_index`;
- compare: `compare_cti_bundles`, `detect_cti_changes`, `correlate_cti_records`;
- integrity: `validate_cti`, `seal_cti`, `verify_cti_integrity` plus tamper rejection;
- reporting: `explain_cti`, `export_cti` across all 5 formats, `cti_report_sections`,
  `render_cti_report`, `track_cti`;
- immutability: caller bundle unchanged after the full flow.

Import graph is a DAG (`model` → none; `reader`, `integrity` → `model`; `compare`,
`inventory` → `model` and `reader`; `reporting` → `model`, `reader`, `compare`,
`inventory`, `integrity`); no cycles, so no import-order regression.

### 4. Schema / migration / routes / static parity

- `db.SCHEMA_VERSION == 20` and `len(db.MIGRATIONS) == 20`; `git diff HEAD~1 HEAD --
  garbage_intel/db.py` is empty, and the stage04 commit adds no migration file. No schema
  change was introduced by the CTI work (correct for an in-memory-only domain).
- `len(api.ROUTES) == 324` with 324 distinct handler names; exactly 9 new
  `^/api/cti-bundle/*` routes, and all 9 referenced handler attributes exist on
  `RequestHandler`.
- `_STATIC_FILES` has 56 entries. On-disk files under `web/` = 56; unregistered = `[]`,
  registered-but-missing = `[]`. `views-cti-bundle.js` is registered with
  `text/javascript; charset=utf-8`, referenced by `web/index.html`, and its view is wired
  via `G.views.ctiBundle` to the `app.js` nav entry.
- Targeted regression run: `tests.test_db_version`, `tests.test_ui_wiring`,
  `tests.test_ui_assets`, `tests.test_api_routes_improvements`, `tests.test_e2e` →
  **34 tests, OK** (118.9 s).
- Broad CTI discovery `python3 -m unittest discover -s tests -p 'test_cti*.py' -q` completed
  with **313 tests, 1 error** (`BrokenPipeError` while the HTTP test client sent a request
  in `tests/test_cti_bundle_api.py`). The same module re-run in isolation on the current
  tree passes **13/13** in 57 s. This is a transient local-socket/server-lifecycle error
  during a long run with several agents concurrently editing the same modules, not a
  dependency/import/architecture regression. A clean full re-run is in flight; the result
  will be appended here when it completes.

## Regressions

**None found.** Specifically: no new third-party dependency, no `db.py`/schema coupling in
the CTI bundle domain, no network/subprocess path, no import cycle, no schema-version or
migration drift, no route-count or static-asset registry drift, and no syntax/whitespace
failure.

The single `BrokenPipeError` in the broad CTI suite is classified as a non-regression:
the failing module passes in isolation, the error is in the test harness's HTTP client
send path rather than in any CTI module, and no import or dependency change is involved.
The coordinating session should still attach a clean full-suite result before closing.

## Recommendation

Accept the ETAPA 004 CTI bundle work from the dependency/import/architecture standpoint;
no corrective action is needed in this domain. Preserve the stdlib-only, no-`db.py`,
no-network/subprocess boundary for `cti_bundle_*.py` in future changes, and keep the
`SCHEMA_VERSION == len(MIGRATIONS)`, 324-route and `_STATIC_FILES` parity guards. Because
several Fase B agents edited the same modules concurrently, the coordinating session
should re-run the prescribed commands once on the final merged tree and attach the full
CTI test-suite result before declaring ETAPA 004 closed. Security/policy findings are out
of this agent's scope and are tracked by D09.
