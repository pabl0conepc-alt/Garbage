# Reviewer R1 — ETAPA 003 (Fase C) architecture / consistency review

Scope (read-only): `garbage_intel/series_*.py` (10 modules), `tests/test_series*.py`
(12 modules), `docs/SERIES_*.md` (11 docs including `SERIES_ANALYSIS.md`), the
`/api/series/*` surface of `garbage_intel/api.py`, and `web/views-series.js`
(with the additive `web/index.html` / `web/app.js` wiring). No source file was
modified and no `git add` / `git commit` was run; this report is the only file
written. Other Fase C agents edited `series_index.py`, its docs and tests
concurrently; the findings below were re-checked against the tree after those
edits (the mandated commands were run twice: 323 tests at first audit, 326 after
the concurrent edits).

## Verdict

**PASS WITH FINDINGS — no blocker.** The mandated checks are green
(323 series tests at first audit, 326 after concurrent agent edits — both
`OK`; `compileall` exit 0). The shared contract is honoured at
runtime by all nine series consumers, the layer graph is acyclic, all nine
closed capabilities map to real functions and real tests, and no series module
imports `db.py`, a third-party package or any network/subprocess/exec primitive.
One **medium** consistency defect (the HTTP `watch` route is a parallel
implementation with different status/head semantics than the offline verb),
three **low** hygiene items and two **informational** notes are recorded below.
None of them breaks the stage, but M1 should be fixed or explicitly documented
before the closure is presented as "the API exposes the same offline verbs".

## Findings

### M1 — Medium: `/api/series/watch` reimplements the watch verb with different semantics and head format

`api.py:3941-4047` computes the baseline/change result inline (via
`inventory_series` + set difference at `:3966-4018`) instead of delegating to
`series_watch.watch_series()` / a shared pure comparator. Two divergences were
verified against the live tree:

1. **Change detection.** `series_watch.py:626-641` classifies a run as `changed`
   when `head != previous["head"]`, even if the inventory `series_id` set is
   unchanged; `tests/test_series_watch.py:89`
   (`test_content_change_with_same_series_ids_is_changed`) locks that behaviour
   in. The API route at `api.py:4020-4022` looks only at added/removed ids and
   ignores the caller-supplied `state["head"]` beyond validating it is a string
   (`:3987-3988`). Probe: events `{...,"score":1}` → `{...,"score":2}` (full
   `series_id` changes, inventory ids do not): offline = `changed`, API =
   `unchanged`.
2. **Head vocabulary.** Offline state/result `head` is `series_id(records)` — a
   bare 64-hex digest (`series_watch.py:623` → `series_common.py:597-606`). The
   API returns `series_digest(records)` — a `sha256:`-prefixed chain head
   (`api.py:4029`, `series_integrity.py:290-302,546-558`). A client cannot
   round-trip `head` between the two surfaces, and the API never compares the
   supplied `head`, so its `state` field is only partly honoured.

`docs/SERIES_ANALYSIS.md:29-31` states the routes "expose the same offline
functions", which is not strictly true for this verb. This is intentional in
one respect (the route must not accept a path or write state — `api.py:3945-3950`),
but the comparison logic itself should be shared.

Recommendation: extract a pure `compare_watch_snapshot(events, previous_ids,
previous_head, *, max_diff)` helper from `series_watch` and call it from both
`watch_series()` and the API route, using the same `head` primitive in both;
add an API test mirroring
`test_content_change_with_same_series_ids_is_changed`. If the API is meant to
stay a deliberately reduced view, document the reduced semantics in
`SERIES_ANALYSIS.md` instead.

### L1 — Low: dead report-section allowlist omits a documented section

`api.py:557-559` defines `_SERIES_REPORT_SECTIONS` with five entries
(`inventory`, `validation`, `classification`, `explanation`, `integrity`) and it
is never referenced anywhere in the file (only `_SERIES_EXPORT_FORMATS` and
`_SERIES_INTEGRITY_MODES` are used). The core `series_report.SECTIONS`
(`series_report.py:131-138`) has six, including `methodology`. The API currently
delegates section validation to `series_report_sections()`, so all six sections
work in practice (probe: `sections=["methodology"]` and the full six-item list
return 200; `"unknown"` returns 400). The stale constant is a trap for a future
boundary hardening change. Recommendation: delete it or derive it from
`series_report.SECTIONS` and actually enforce it.

### L2 — Low: stale API documentation citation

`docs/SERIES_ANALYSIS.md:68` cites `docs/API_REFERENCE.md` as the detail source
for the `/api/series/*` routes and `views-series.js`. `API_REFERENCE.md` contains
no series section (a case-insensitive search for `api/series`, `views-series`,
`series report` yields no route documentation). Recommendation: add a short
series route table there or point the cell at `api.py:3660-4047`,
`tests/test_series_api.py` and `web/views-series.js`.

### L3 — Low: pre-integration fallback scaffolding remains in all nine consumers

Every `series_*` module except `series_common.py` still carries a
`try: from .series_common ... except ImportError/Exception` branch plus local
re-implementations of `coerce_events`, `normalise_timestamp`, `series_id`,
`Result`, `ValidationError` and `SeriesLimitError` (e.g.
`series_catalog.py:57-88,198-342`, `series_export.py:80-138,452-472`,
`series_watch.py:47-61`, `series_explain.py:50-121`). `series_common.py` is on
disk and all bindings resolve to the shared objects — a runtime identity probe
confirmed `ValidationError`, `SeriesLimitError`, `Result`, `coerce_events`,
`validate_events`, `series_id`, `normalise_timestamp` and `canonical` are the
shared classes/functions wherever a module exposes them. The fallbacks are
therefore dead in production, but they duplicate the contract and some are not
contract-faithful: the dormant stub in `tests/test_series_integrity.py:31-120`
returns a `Coerced` object where `coerce_events()` must return a list, and
`series_explain.py:63` / `series_watch.py:61` catch broad `Exception` around the
import, which could mask a genuine import-time regression and silently switch
semantics. Docstrings/tests still say "before integration" even though T001 is
done. Recommendation: remove the dead branches (or at least narrow them to
`ImportError` and add a test asserting the shared symbols are bound).

### I1 — Informational: citation precision in the closure matrix

All 12 capability rows and all cited symbols/tests exist; every cited test was
confirmed (AST) to be a real test method and to call the cited function. Two
minor imprecisions: (a) the three cited `test_series_export.py` tests exercise
`to_json` / `to_csv` / `to_markdown` rather than the cited `exportar` /
`exportar_result` wrappers directly, although other tests in the same file do
cover those wrappers (`:143,152,174,218`); (b) `tests/test_w3_19b.py:148` points
at `temporal_pivot`, while `group_by_temporal_signature` is cited at `:321` and
is present there. Consider tightening the citations in both
`FEATURE_STATUS.json` and `SERIES_ANALYSIS.md`.

### I2 — Informational: two reason-code grammars coexist

`series_common.issue()` emits `CODE: detail` with upper-snake codes and
`series_common.reason()` parses that form, while `series_validation` emits
`scope[i]: reason=lowercase_code detail=...` and parses the first `reason=`
token itself (`series_validation.py:269-287`). `series_report._issue_rows()`
(`series_report.py:343-367`) bridges the two by upper-casing the validation
code. No misparse was found in the current composition paths, and the validation
format is documented (`docs/SERIES_VALIDATION.md:66-73`), so this is a note only
— similar to the advisory already recorded in `debug-10.md`.

## Checks performed

| # | Command / method | Result |
| --- | --- | --- |
| 1 | `python3 -m unittest discover -s tests -p 'test_series*.py' -q` | first audit: `Ran 323 tests ... OK` (~91 s); re-run after concurrent edits: `Ran 326 tests ... OK` (~84 s) |
| 2 | `python3 -m compileall -q garbage_intel tests` | exit 0, no output |
| 3 | Fresh-process import graph for each `series_*` module and `api` | `common → errors`; `catalog/index/validation/integrity/classifier/explain/export → common` (+ documented sibling reuse of `temporal_hunt`, `validation`, `catalog`); `report → all of the above`; `watch → common, catalog, integrity`; `api → series_*`. No series module imports `api` or `web`; no cycle. |
| 4 | AST/grep of every import and call in `series_*.py` | stdlib only plus local siblings; no `db.py`, SQL, third-party, `socket`, `subprocess`, `urllib`, `eval`/`exec`, threads, timers or schedulers. `__import__` in `series_report.py:87-93` takes only six hard-coded literals. Writes occur only in `series_index.write_index()` and `series_watch.write_watch_state()` at explicit operator paths (temp+fsync+`os.replace`). |
| 5 | Runtime identity probe of shared symbols in all nine consumers | all bound symbols are the `series_common` originals (no silent fallback) |
| 6 | Capability matrix probe (functions + AST test methods + call sites for 9 closed rows, plus the 3 pre-existing line citations) | all exist; `temporal_hunt.py:1067/622/1459/543`, `static_triage.py:1209`, `malware_triage.py:1168` point at the named functions. `FEATURE_STATUS.json`: 732 capabilities / 59,292 proposals; counts 207/348/134/0/43 match `SERIES_ANALYSIS.md`. |
| 7 | Live API probes (loopback test server) | 9 POST routes gated/capped; report sections behaviour (see L1); watch divergence reproduced (see M1) |
| 8 | `node --check web/views-series.js`, `python3 -m unittest tests.test_ui_assets -q`, `python3 -m json.tool docs/implementation/FEATURE_STATUS.json`, `git diff --check` | all clean; `views-series.js` has no `fetch`/`eval`/`innerHTML`; one script tag in `index.html`, one `module: "analytics"` nav item in `app.js` |
| 9 | `python3 -m unittest discover -s tests -q` (extra, not mandated) | terminated by the harness timeout at 600 s (exit 143 / SIGTERM) with an empty buffered log; this is a run-duration artifact, **not** a test failure. The mandated series suite (check 1) is the authoritative gate and passed. |

## Recommendation

- **Accept ETAPA 003 on the architecture/consistency axis.** Layer boundaries,
  contract reuse, offline/read-only behaviour and capability bookkeeping are
  sound; the mandated verification commands pass.
- **Fix or document M1** before calling the HTTP surface equivalent to the
  offline verbs. It is a small, local refactor (shared comparator in
  `series_watch`) plus one API test, not a redesign.
- Treat L1–L3 as housekeeping: remove the unused constant, repair the doc link,
  retire the pre-integration fallbacks. I1/I2 need no code change.
- No source file was modified; no git command was run; only this review file was
  created.
