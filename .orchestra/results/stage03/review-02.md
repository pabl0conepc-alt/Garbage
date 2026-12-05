# R2 — Final security / policy review of the Anomalias (séries temporais) domain (ETAPA 003 / Fase C)

Reviewer: R2 (Fase C), read-only. Scope: `garbage_intel/series_*.py` (10 modules),
`tests/test_series*.py` (12 modules), `docs/SERIES_*.md` (11 docs), the
`/api/series/*` surface of `garbage_intel/api.py`, and `web/views-series.js` /
`web/index.html` / `web/app.js`.

**No scope file was modified; no `git add` / `git commit` was run. The only file
written by this review is this report.** All probes were in-memory or used
`tempfile.TemporaryDirectory`. `git status --short` was empty at the start of the
review and `git diff --check` exited 0 throughout. Other agents concurrently
changed `.orchestra/history.md`, `.orchestra/input/stage04-packages.json` and added
`review-05.md`; none of those changes were made by this reviewer.

## Verdict

**FAIL — one blocking policy violation remains (R2-01). Do not close ETAPA 003 on the
security/policy axis until it is fixed.** Nine of the ten requested confirmations pass:
explain, export, report, catalog, watch, UI and all API field allow-lists correctly
drop people fields (including nested, aliased, padded and zero-width variants), there is
no network/subprocess/exec/scheduler/external dependency, generated text carries no
causal or attribution language, and index/watch state is confined to explicit operator
paths with bounded reads and fail-closed validation. However, `build_series_index()`
emits **plaintext people field values and their mangled key names** when an event's
`provenance` is a mapping — a nested people-field leak that reaches HTTP 200 via
`POST /api/series/index`. The catalog was hardened against exactly this shape
(debug-01 finding 7, `tests/test_series_catalog.py:154`), but the index was not.

## Violations

### R2-01 (BLOCKING) — nested people fields leak through `build_series_index` / `POST /api/series/index`

- **Location:** `garbage_intel/series_index.py:315-322` (`_provenance_text`),
  `:345` (`_normalise_event`), `:641-643`, `:657` (grouped `provenance` list emitted
  into the index document); reachable through `garbage_intel/api.py:3909-3916`
  (`api_series_index` passes `_series_source(payload)` straight to
  `build_series_index`, then `_series_jsonable` serialises the result unchanged).
- **Cause:** `_provenance_text` takes a `Mapping` provenance and returns
  `_canonical_bytes(_json_safe(value)).decode(...)` — the **whole mapping** is
  stringified. Unlike `series_catalog` (`_PROVENANCE_KEYS` allowlist), no key filter
  is applied. `series_id`/`signature` are provenance-independent, but the plaintext
  `provenance` list is part of the returned document.
- **Evidence (exact output):** an event with
  `provenance={"username":"R2_LEAK_USERNAME","email":"R2_LEAK_EMAIL","author":"R2_LEAK_AUTHOR","user\u200bname":"R2_LEAK_ZW_USER","e\u200dmail":"R2_LEAK_ZW_EMAIL"," author ":"R2_LEAK_PAD_AUTHOR","EmailAddress":"R2_LEAK_ALIAS_EMAILADDR","owner_id":"R2_LEAK_OWNERID","system":"alpha","source":"beta"}`
  produced:

  ```
  PROVENANCE MAPPING LEAK VIA build_series_index:
    emitted provenance = ['{" author ":"R2_LEAK_PAD_AUTHOR","EmailAddress":"R2_LEAK_ALIAS_EMAILADDR","author":"R2_LEAK_AUTHOR","email":"R2_LEAK_EMAIL","e\u200dmail":"R2_LEAK_ZW_EMAIL","owner_id":"R2_LEAK_OWNERID","source":"beta","system":"alpha","username":"R2_LEAK_USERNAME","user\u200bname":"R2_LEAK_ZW_USER"}']
    R2_LEAK_USERNAME         present_in_index=True
    R2_LEAK_EMAIL            present_in_index=True
    R2_LEAK_AUTHOR           present_in_index=True
    R2_LEAK_ZW_USER          present_in_index=True
    R2_LEAK_ZW_EMAIL         present_in_index=True
    R2_LEAK_PAD_AUTHOR       present_in_index=True
    R2_LEAK_ALIAS_EMAILADDR  present_in_index=True
    R2_LEAK_OWNERID          present_in_index=True
  ```

  Direct handler call (no sockets) confirmed the HTTP surface:

  ```
  api_series_index status: 200
  emitted provenance: ['{"email":"R2_API_LEAK_EMAIL","system":"alpha","username":"R2_API_LEAK_USER"}']
  R2_API_LEAK_USER in HTTP payload: True
  R2_API_LEAK_EMAIL in HTTP payload: True
  ```
- **Policy conflict:** `docs/SERIES_ANALYSIS.md:23,87` state "People, username and
  profile fields are not read or emitted" / "No people fields are read or emitted;
  provenance is kept separate"; `docs/SERIES_INDEX.md:33-34` states "No person or
  attribution field is inferred." debug-10's verdict ("the index document exposes
  only digests") does not hold for mapping-shaped provenance.
- **Coverage gap:** no index test feeds a people-bearing provenance mapping
  (`tests/test_series_index.py`, `tests/test_series_integration.py:82` use only
  `{"system": ...}`); catalog does have such a regression test. The 323-test series
  suite passes and cannot detect this.
- **Minimal fix (for the implementing agent, not applied here):** apply the same
  declared, non-person provenance allowlist used by `series_catalog` inside
  `series_index._provenance_text` for the `Mapping` branch (e.g. read only
  `system`/`source`/`origin`, ignore everything else, and never stringify nested
  mappings wholesale), plus a regression test covering nested/aliased/padded/
  zero-width keys in `provenance` for both `build_series_index` and the index API
  route.

### Non-blocking residual observations (not blockers; tracked for the policy owner)

1. **(P2) Shared coercion retains people fields and uses them in identity digests.**
   `series_common._canonical_fields` (`series_common.py:397-410`) copies every caller
   key verbatim; `coerce_events(withp)[0].get("author") == "Bob"` and
   `series_id(base) != series_id(base + email)` were reconfirmed; the index
   `signature` likewise changes. No plaintext reaches a domain verb output except
   R2-01, and a digest is a content key, not a person key — but
   `docs/SERIES_COMMON.md:9` and `docs/SERIES_ANALYSIS.md:23` overstate the guarantee.
   Same contract/doc decision D10 advisory 1 recommended.
2. **(P3) Causal-looking *opaque caller identifiers* are preserved verbatim.** With a
   hostile `event_id`/`reason`/`evidence_ref`, the module-generated text is clean —
   `generated statement/issue/note texts with causal phrases: NONE` — but the caller's
   own strings survive in `explain` `evidence_refs`/`annotated_events` (2/1 hits) and
   in report `sections.inventory.items[0].native_ids[0]`. The regression test
   `test_caller_text_cannot_emit_causal_claims` (`tests/test_series_explain.py:294`)
   scopes the guarantee to generated statements/issues/notes, so this is not an
   emitted causal claim; record it only if policy forbids the literal tokens too.
3. **(P3) `validate_series` echoes rejected people field *names*** (e.g.
   `reason=unknown_field detail=author`) — a fail-closed structural diagnostic with no
   person value; D10 advisory 2.
4. **(P3) `watch_series(..., name=...)` persists an explicit operator label** in state
   (`watch` returned `status=baseline`, `name` key present, no event people markers
   in the state file); D10 advisory 3.

## Confirmed fixes / clean checks

- **People fields (nested/aliased/padded/zero-width) in domain verbs:** 19 unique
  marker values injected at top level, inside a nested `meta` dict, in a list of
  dicts, in annotation `event`/`provenance`, and as `EmailAddress`, `created_by`,
  `owner_id`, `fullname`, `" author "`, `"  EMAIL  "`, `user\u200bname`, `e\u200dmail`.
  `value_leaks=0 key_leaks=0` for catalog, validate, classify, explain, export
  (json/csv/markdown), report (json/csv/markdown), integrity seal and index build
  (the single index hit is R2-01 above, via provenance mapping).
- **Catalog:** nested provenance mapping yields no people keys/markers (negative
  control passes); only declared non-person provenance survives.
- **Watch:** state file on disk contains no event-derived people markers; hashes and
  operator label only; atomic write verified.
- **UI:** `web/views-series.js` — forbidden-sink grep `NO_MATCH`, people-token grep
  `NO_MATCH`, exactly nine same-origin `/api/series/*` calls, no external URL;
  `web/index.html:52` has exactly one `views-series.js` script tag;
  `web/app.js:94` adds one additive NAV item gated on `module: "analytics"`.
  `tests.test_ui_assets` → `Ran 11 tests ... OK`.
- **No network / subprocess / exec / scheduler / external deps:** AST scan of all 10
  modules found no forbidden import; every `compile` call is `re.compile`; the only
  `__import__` (`series_report.py:90`) is `_optional_import` called solely with six
  hard-coded sibling module names. `datetime.now()` is used only as a pure default
  clock in watch. Socket guard test passes with an armed canary.
- **Path containment / bounded IO / fail-closed:** `write_index`/`read_index` and
  `write_watch_state`/`read_watch_state` reject `../`, absolute sibling and symlink
  escapes; oversized index (>10 MiB) raises `SeriesLimitError`; malformed JSON,
  missing/malformed state seal, non-integer `run_count` fail closed;
  `query_series_index(limit=1)` returned 1 of 2 matched entries.
- **API hygiene:** all nine routes are POST-only, body-capped, module-gated, reject
  unknown fields with `400 VALIDATION_ERROR`, normalise limits to `413`, disabled
  analytics to `409`, mutate no workspace state, and leave no state file.
  `_STATIC_FILES` includes `views-series.js`; schema version remains 20.

## Commands

All run read-only from `/home/pablo/Documentos/Projeto Padrão/Garbage` with
`PYTHONDONTWRITEBYTECODE=1`; inline probes created no repository files.

1. `git status --short` → empty. `git diff --check` → exit 0.
2. People-leak probe (inline Python, 19 markers × 12 outputs) — exact summary:

   ```
   PEOPLE-FIELD LEAK PROBE (markers at top/nested/aliased/padded/zero-width keys)
     catalog/inventory                  value_leaks=0 key_leaks=0
     validate                           value_leaks=0 key_leaks=0
     classify                           value_leaks=0 key_leaks=0
     explain                            value_leaks=0 key_leaks=0
     export:json                        value_leaks=0 key_leaks=0
     export:csv                         value_leaks=0 key_leaks=0
     export:markdown                    value_leaks=0 key_leaks=0
     report:json                        value_leaks=0 key_leaks=0
     report:csv                         value_leaks=0 key_leaks=0
     report:markdown                    value_leaks=0 key_leaks=0
     integrity:seal                     value_leaks=0 key_leaks=0
     index:build                        value_leaks=1 key_leaks=0 ['MARK_NEST_PROV_USER']
   ```
3. Index provenance-mapping probe and direct API handler probe — exact output quoted in R2-01.
4. Watch/catalog control probe — `CATALOG ... markers leaked: []`,
   `provenance keys emitted: []`; `WATCH state file people markers leaked: []`,
   `WATCH status: baseline operator label stored: True`.
5. Causal-language probe — `generated statement/issue/note texts with causal phrases: NONE`;
   opaque fields retain caller tokens (`evidence_refs=2, annotated_events=1`); report
   hit confined to `sections.inventory.items[0].native_ids[0]`.
6. Containment/fail-closed probe — exact output:

   ```
   write_index inside base: True file: True
   write_index escape ../                       OK ValidationError: index: reason=path_outside_directory
   write_index escape absolute sibling          OK ValidationError: index: reason=path_outside_directory
   read_index escape outside directory          OK ValidationError: index: reason=path_outside_directory
   read_watch_state escape outside              OK ValidationError: state_path must stay inside the operator directory
   write_watch_state escape                     OK ValidationError: state_path must stay inside the operator directory
   read_index via symlink escape                OK ValidationError: index: reason=path_symlink
   read_index oversized (>10MiB)                OK SeriesLimitError: index_bytes limit exceeded: 10485761 > 10485760 (index)
   read_index malformed json                    OK ValidationError: index: reason=json_invalid
   query_series_index limit=1 -> returned: 1 matched: 2
   ```
7. Socket guard:
   `python3 -m unittest tests.test_series_integration.NegativeTests.test_socket_guard_fails_on_any_network_use -v`
   → `Ran 1 test in 0.261s — OK` (patches sockets/urlopen/subprocess; canary proves armed).
8. AST static scan of `garbage_intel/series_*.py`: forbidden imports `NONE`;
   forbidden calls after triage `NONE` (11 `compile` hits all `re.compile`; one
   `__import__` with hard-coded sibling names). Top-level imports stdlib + local only.
9. UI grep: `grep -nE 'fetch\(|XMLHttpRequest|WebSocket|eval\(|new Function|innerHTML|outerHTML|document\.write|localStorage|setTimeout|setInterval|requestAnimationFrame|https?://|require\(|import\(' web/views-series.js` → `NO_MATCH`;
   people-token grep → `NO_MATCH`.
10. `for f in web/*.js; do node --check "$f"; done` → `node_check_fail=0`.
11. `python3 -m compileall -q garbage_intel tests` → exit 0.
12. `python3 -m json.tool docs/implementation/FEATURE_STATUS.json >/dev/null` → exit 0.
13. `python3 -m unittest discover -s tests -p 'test_series*.py'` → `Ran 323 tests in 87.367s — OK`.
14. `python3 -m unittest tests.test_ui_assets -q` → `Ran 11 tests ... OK`.
15. Rechecked shared primitive: `coerce_events retains author: Bob`;
    `series_id changes when only email added: True`;
    `index signature changes when only email added: True`.

## Recommendation

**Return ETAPA 003 (Fase C) to implementation for R2-01; do not accept as ship-ready
yet.** The fix is small and localised: give `series_index._provenance_text` the same
non-person provenance allowlist as `series_catalog` (never stringify a caller mapping
wholesale), add a regression test for nested/aliased/padded/zero-width people keys in
provenance at both `build_series_index` and `POST /api/series/index`, and re-run the
323-test series suite plus this probe. Once R2-01 is closed, accept on the
security/policy axis and keep observations 1-4 on record as documentation/clarity
items — in particular resolve the D10 advisory 1 contract/doc decision and, if
policy forbids even opaque caller tokens, obtain a policy-owner ruling rather than
silently treating them as leaks. Retain the socket guard, people-field probes and
path-containment negatives as permanent CI guards.
