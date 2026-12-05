# D06 — Adversarial audit of the series API and UI (ETAPA 003 / Fase B)

Scope audited: `garbage_intel/api.py` (nine `/api/series/*` routes and the
series-only decorator/helpers), `tests/test_series_api.py`, `web/views-series.js`,
`tests/test_ui_assets.py`. Core series modules were read only (outside edit scope).

## Verdict

**FAIL before fix — two confirmed correctness/availability defects, both on
`/api/series/integrity` in `verify` mode. Both fixed in scope with regression
tests added.** No XSS/eval/innerHTML sink, no people field, no module-gating,
read-only, duplicate-registration or body-cap defect found on any of the nine
routes or in the UI.

The rest of the surface is sound: every route starts with
`self._module("analytics")`, allow-lists top-level fields (and the nested
`schema`, `query`, `state` objects), is registered exactly once as `POST` with
`MAX_BODY_BYTES`, and never writes a case/schema/watch file. Core
`SeriesLimitError` is normalised to the standard `413 PAYLOAD_TOO_LARGE`
(verified with 501 distinct in-memory series, ~40 KiB body, against all nine
routes) and core `ValidationError` to `400 VALIDATION_ERROR`.

## Defects

### D1 — HIGH: malformed `seal` object crashes the request instead of returning an error

- **Location**: `garbage_intel/api.py:3855-3881` (original; `api_series_integrity`,
  verify branch) — `verify_series_seal(events, payload.get("seal"), **kwargs)`
  passed the caller's `seal` straight to the core with no boundary validation.
  Core raise site: `garbage_intel/series_integrity.py:618` —
  `_read_seal` does `raise TypeError("seal must be a seal result, a mapping or a digest string")`
  for any value that is neither a string nor a mapping.
- **Why it escapes**: `_series_endpoint` (api.py:574-610) catches only
  `SeriesLimitError`, `PayloadTooLargeError` and `SeriesValidationError`.
  `_dispatch` (api.py:1525-1541) catches `AppError`, `ValueError`, `NetworkError`
  and `sqlite3.Error` — but **not `TypeError`**. The handler therefore dies and
  the client gets `RemoteDisconnected` with no HTTP response at all.
- **Failing scenario**: `POST /api/series/integrity`
  `{"source": [...], "seal": [1,2,3], "mode": "verify"}` (or `"seal": 42`,
  `true`, `3.5`, `null`). Reachable with a tiny, normal request.
- **Observed**: connection closed with no response; server traceback ends in
  `TypeError` at `series_integrity.py:618`.
- **Expected**: `400 {"code":"VALIDATION_ERROR","error":"seal ..."}` — the
  decorator's own docstring promises that malformed requests keep the standard
  400 envelope.
- **Minimal fix**: validate the declared shape at the boundary before calling
  the core: accept only `str` (bare digest) or `dict` (seal object); anything
  else raises `ValidationError`. Explicit `"seal": null` is rejected the same
  way. Fix now at `garbage_intel/api.py:3873-3886`.

### D2 — HIGH: documented `declared_digest`-only verification always crashes

- **Location**: same verify branch. The route explicitly allows the combination
  (`if "seal" not in payload and "declared_digest" not in payload: raise ...`),
  but then passed `payload.get("seal")`, which is `None` when the caller omitted
  `seal`. `None` reaches `_read_seal` and raises the same `TypeError` as D1.
- **Failing scenario**: `POST /api/series/integrity`
  `{"source": [...], "declared_digest": "sha256:<64hex>", "mode": "verify"}`.
  This is a mode the route advertises as valid, and
  `tests/test_series_integration.py:346` already exercises it at the core level.
  Existing API tests only ever sent a full seal object, so the path was never
  covered over HTTP.
- **Observed**: connection closed with no response; the advertised mode is 100%
  broken over the API.
- **Expected**: `200` with a normal integrity report — `valid: true` when the
  declared digest matches the recomputed head, `valid: false` with a
  `HEAD_MISMATCH` issue when it does not.
- **Minimal fix**: when `seal` is absent, present the declared digest as the
  declared head (`{"head": declared_digest}`) and pass that mapping to
  `verify_series_seal`. The core fails closed on a headless mapping (an
  in-flight core edit added a `HEAD_INVALID` issue for a missing head), so an
  empty object could not verify any series; supplying the head faithfully
  represents the caller's declaration and works under both core revisions.
  Fix now at `garbage_intel/api.py:3876-3897`.

### Regression tests added

- `tests/test_series_api.py:351`
  `test_integrity_verify_rejects_malformed_seal_with_validation_error` — five
  bad shapes (list/int/None/bool/float) all return `400 VALIDATION_ERROR`.
- `tests/test_series_api.py:365`
  `test_integrity_verify_accepts_declared_digest_without_seal` — matching digest
  returns `200 valid: true`; mismatched digest returns `200 valid: false` with a
  `HEAD_MISMATCH` issue; a bare digest string as `seal` still verifies.

Both tests fail on the unfixed code (connection error) and pass after the fix.

## Checks that passed (no finding)

- **Unknown fields**: top level on all nine routes; nested `schema` (validate),
  `query` (index), `state` (watch), plus all scalar type/bound helpers —
  360 adversarial HTTP probes (40 malformed variants × 9 routes) produced only
  the three integrity anomalies above; after the fix: **0 anomalies**.
- **Standard codes**: every 4xx seen in the probe used `VALIDATION_ERROR`,
  `PAYLOAD_TOO_LARGE`, `MODULE_DISABLED` or `UNSUPPORTED_MEDIA_TYPE`. Core
  `SeriesLimitError` is normalised (501-series probe → `413 PAYLOAD_TOO_LARGE`
  on inventory/watch). No series-specific code ever leaked to the envelope.
- **Module gating**: all nine handlers call `_module("analytics")` first →
  `409 MODULE_DISABLED` when disabled; UI nav entry
  (`web/app.js:94`, `module: "analytics"`) is filtered by `moduleEnabled` at
  `web/app.js:1694`.
- **Read-only**: no case/schema mutation (`SCHEMA_VERSION` 20, `MIGRATIONS` 20),
  no activity rows added, no watch state file written; no caller-controlled
  path is opened anywhere on the surface.
- **Registration/caps**: nine distinct `POST ^/api/series/...$` routes, one each,
  all with `MAX_BODY_BYTES`; oversized body → `413 PAYLOAD_TOO_LARGE`.
- **UI**: `web/views-series.js` uses only same-origin literal routes and the
  `el()`/`createTextNode` helper (web/app.js:287); no `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, dynamic
  `href`/`src` or `javascript:` appears in the file. All rendered values pass
  through `project()`/`clip()` into text nodes. The `FIELDS` allow-list contains
  no people/username/credential field (`identity` here is the series identity
  hash, not a person field). `node --check` passes. No UI regression was found,
  so `tests/test_ui_assets.py` was left untouched.

## Commands

```
cd "/home/pablo/Documentos/Projeto Padrão/Garbage"
python3 -m unittest tests.test_series_api -q
  -> Ran 22 tests ... OK   (was 20 before the two regression tests)
node --check web/views-series.js
  -> OK
git diff --check
  -> clean
python3 /home/pablo/.probe-d06/series_probe.py   # 360 read-only HTTP probes, temp DB
  -> anomalies: 3 before fix, 0 after fix
```

Note: other in-flight agents modified `api.py`/`test_series_api.py` (a read-only
`baseline` option for the watch route) and `series_integrity.py` (fail-closed
`HEAD_INVALID` for headless seal declarations) in the shared worktree during
this audit. Those edits were left untouched; D06's own diff is confined to the
integrity verify branch and the two new tests inside its exclusive scope. The
declared-digest fix was adapted to the new core semantics and re-verified. No
git add/commit was performed.

## Recommendation

Fase B can be closed for D06: both defects are fixed, standard error codes are
preserved, and read-only/module-gating/body-cap behaviour is unchanged.
