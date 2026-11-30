# D05 — ETAPA 004 CTI API/UI: adversarial audit and fix

Audit agent: D05 (Fase B). Exclusive edit scope honoured:
`garbage_intel/api.py` (CTI section only), `tests/test_cti_bundle_api.py`,
and `.orchestra/results/stage04/debug-05.md`. `web/views-cti-bundle.js` was
inspected but needed no change. No other project file was edited and no
`git add`/`git commit` was run.

## Verdict

**PASS after fix — 17/17 tests green, zero skips; JS syntax valid.** The nine
routes already enforced the documented envelope, module gate, read-only
contract, body cap and route uniqueness. Three real boundary gaps were found:
people fields were only checked at the top level, the object-count cap did not
apply to list-shaped bundles, and a deeply nested JSON *string* bundle raised
an uncaught `RecursionError` (dropped connection, no HTTP error code). All
three were fixed with minimal, CTI-local changes and pinned with regression
tests. The UI was clean as shipped.

## Method

Probed all nine routes with the in-memory stand-ins from the existing suite
(loopback HTTP, no real I/O): malformed bundles, wrong shapes (`None`, number,
list, string, boolean), top-level/nested/aliased people fields, dict- and
list-shaped oversized bundles, deeply nested JSON strings, unknown top-level
and nested control fields, disabled `cti-exchange`, path-like strings in every
string-bearing field, and exact route registration. UI source was scanned for
HTML/JS injection sinks and people-field names. A separate smoke test with the
**real** CTI modules confirmed a legitimate STIX bundle (including
`created_by_ref` and an `identity` object) is still accepted after hardening.

## What was verified

| Check | Result | Evidence |
| --- | --- | --- |
| Standard error codes | PASS | 400 `VALIDATION_ERROR`, 413 `PAYLOAD_TOO_LARGE`, 409 `MODULE_DISABLED`; no dropped responses after fix. |
| No mutation / read-only | PASS | `api.list_activities` total unchanged across all nine verbs. |
| No path input | PASS | `"/etc/passwd"` as bundle fails JSON decode → 400; control fields are allowlisted. |
| Route registered once | PASS | 324 routes total; each of the nine is a single POST registered with `MAX_BODY_BYTES`; no GET/PUT/PATCH/DELETE twin. |
| Body cap | PASS | `Content-Length > MAX_BODY_BYTES` → 413; encoded bundle byte cap retained. |
| Unknown fields | PASS | Every route rejects `unexpected`; nested index `query` fields allowlisted. |
| Disabled module | PASS | All nine return 409 `MODULE_DISABLED` with `cti-exchange` named. |
| UI safety | PASS | No `eval`/`new Function`/`innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`; output only via `el()`/`createTextNode`; no people fields. |

## Defects found and fixed

### D05-01 — People fields bypassed the boundary through nested objects (HIGH)

* **Location (before fix):** `garbage_intel/api.py:893-904` in
  `_cti_bundle_value` (now replaced by `_cti_is_people_key` at line 890 and
  `_cti_check_fields` at line 907).
* **Failing scenario:** `POST /api/cti-bundle/inventory` with
  `{"bundle": {"type":"bundle","objects":[{"type":"indicator","author":"alice"}]}}`
  and with `{"objects":[{"meta":{"username":"carol"}}]}`; likewise list-shaped
  bundles `[{"type":"indicator","creator":"x"}]`.
* **Observed:** `200 OK` — the core received the `author`/`username`/`creator`
  fields. Only the bundle's top-level keys were inspected.
* **Expected:** `400 VALIDATION_ERROR` with `unsupported bundle fields: ...`
  and no field value echoed, as the top-level test already asserted.
* **Minimal fix:** added `_cti_is_people_key`, which also recognises separator/
  camelCase aliases (`e-mail`, `user_name`, `firstName`) like the offline CTI
  modules do, and `_cti_check_fields`, which walks dictionaries and lists at
  every nesting level (bounded by `_CTI_MAX_NESTING = 32`). `_cti_bundle_value`
  now calls it before returning the parsed bundle, so all nine routes inherit
  the guard. Regression test:
  `test_people_fields_are_rejected_at_every_nesting_level` (line 445).

### D05-02 — Object-count cap bypassed by list-shaped bundles (MEDIUM)

* **Location (before fix):** `garbage_intel/api.py:905-909` — the
  `len(objects) > _CTI_MAX_OBJECTS` check lived inside `if isinstance(parsed, dict)`.
* **Failing scenario:** a bundle submitted as a bare JSON list of 20,001 tiny
  objects (`~460 KB`, below the 1 MiB byte cap), e.g.
  `{"bundle": [{"type":"indicator"}, ...]}` or `{"objects": [...]}` via the
  alias, on every route.
* **Observed:** object count was never checked; the oversized bundle reached
  the core verb. The dict-shaped equivalent correctly returned
  `413 PAYLOAD_TOO_LARGE` / `objects limit exceeded`.
* **Expected:** the same 413 for both shapes.
* **Minimal fix:** an `elif isinstance(parsed, list) and len(parsed) > _CTI_MAX_OBJECTS`
  branch with the identical `PayloadTooLargeError` (line 949-952). The size
  checks now run before the deep walk so oversized input still fails fast.
  Regression test: `test_list_shaped_bundles_respect_object_count_limit`
  (line 473).

### D05-03 — Deep JSON-string bundle caused an uncaught RecursionError (MEDIUM)

* **Location (before fix):** `garbage_intel/api.py:884-887, 911-913` —
  `json.loads(text)` / `json.dumps(parsed)` only caught `TypeError`/`ValueError`.
* **Failing scenario:** `{"bundle": "[[[...2000 deep...]]]"}` (well under the
  body cap) on any of the nine routes.
* **Observed:** `RecursionError` escaped `_cti_endpoint` and `_dispatch` (which
  do not catch it); the client saw `RemoteDisconnected` with **no HTTP status
  or error envelope**. At ~100,000 levels `json.loads` itself overflowed.
* **Expected:** a standard `400 VALIDATION_ERROR`, never a dropped connection.
* **Minimal fix:** `RecursionError` added to both `except` tuples
  (lines 937 and 957), plus the bounded depth walk from D05-01 which rejects
  deep-but-parseable structures with `400` before rendering. Regression test:
  `test_deeply_nested_json_bundle_uses_standard_error` (line 494).

### UI — no defect (verified, no edit)

`web/views-cti-bundle.js` uses `JSON.parse`, `el()`/`createTextNode` and a
closed field allowlist; it contains no injection sink and no people-field name.
Added a static regression guard
`test_ui_view_has_no_html_injection_sink_or_people_fields` (line 514) so a
future change cannot reintroduce one.

## Out-of-scope observations (not changed)

* An unexpected exception raised by a core verb that is neither `AppError` nor
  `ValidationError`-shaped (e.g. an `AttributeError` from the deliberately
  simple test stand-in when given a list bundle) still propagates past
  `_dispatch` and closes the connection without a 500 envelope. The real CTI
  modules handle both dict and list bundles, so this was not reproducible
  with production code; changing the shared `_dispatch` is outside the CTI
  edit scope.
* The same shared `_body` path would raise an uncaught `RecursionError` for a
  *raw JSON body* nested deeper than Python's decoder limit. The CTI-specific
  string vector is fixed above; the shared parser is not.

## Verification commands

```
python3 -m unittest tests.test_cti_bundle_api -q   # Ran 17 tests ... OK
node --check web/views-cti-bundle.js               # no output (valid)
```

Both were run after all edits. The 13 pre-existing tests remained green
throughout; the four new tests are listed above.
