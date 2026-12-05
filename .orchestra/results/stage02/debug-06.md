# D06 — Adversarial review of the new Git API and UI (ETAPA 002 / Fase B)

Scope (read-only audit): `garbage_intel/api.py` (Git routes only), `tests/test_git_api.py`,
`web/views-git.js`, `web/index.html`, `web/app.js`, `tests/test_git_integration.py`.

## Verdict

**FAIL (one confirmed defect; no XSS, no network/subprocess/eval sink found).**

The Git HTTP surface is read-only, loopback-only, module-gated, strictly allow-listed
at the top and source level, does not mutate workspace/schema state, and the UI builds
every node with `el()` → `createTextNode` (no `innerHTML`/`eval`/dynamic attributes).
Core bounds (objects/refs/bytes, zlib inflation) fail closed and people/username fields
are scrubbed by `git_reporting._scrub`/`export_git`. All 28 required tests and
`node --check` pass.

However, **core `GitLimitError` is not normalised at the HTTP boundary**: three routes
return an undocumented `GIT_LIMIT_EXCEEDED` error code instead of the API's standard
`VALIDATION_ERROR` / `PAYLOAD_TOO_LARGE`, directly contradicting the contract stated in
`_git_endpoint`'s docstring. This is exploitable with a ~240 KiB request (well under the
1 MiB cap), so it is reachable by any normal client, not just an extreme payload.

## Defects

### D1 — MEDIUM: `GitLimitError` escapes error-code normalisation (`GIT_LIMIT_EXCEEDED`)

- **Locations**
  - `garbage_intel/api.py:98` — only `ValidationError as GitValidationError` is imported; `GitLimitError` is not.
  - `garbage_intel/api.py:388-406` — `_git_endpoint` catches **only** `GitValidationError`. Its docstring claims "all malformed requests use the same code as every other route; size failures still travel as `PAYLOAD_TOO_LARGE`" — false for core-raised limits.
  - `garbage_intel/git_model.py:89-98` — `GitLimitError(PayloadTooLargeError)` carries `status = 413` and `code = "GIT_LIMIT_EXCEEDED"`.
  - `garbage_intel/api.py:1310-1311` — `_handle_app_error` forwards `error.code` verbatim, so the Git-specific code reaches the client.
  - Affected call sites: `garbage_intel/api.py:3276` (`inventory`), `:3302/:3310` (`compare`), `:3415` (`index`). Other Git routes (validate/integrity/explain/export/report/track) catch the same overflow internally and return `200` with an issue — inconsistent behaviour for the same malformed source.

- **Exploit / failure scenario**
  POST `/api/git/inventory` with a source containing 20,001 tiny objects (`{"<40-hex>": base64("x")}`) — about 240 KiB, safely below `MAX_BODY_BYTES = 1 MiB`. `inventory_git` → `coerce_source` raises `GitLimitError("objects", 20001, 20000)`. The decorator does not catch it; `_dispatch` catches `AppError` and emits `{"code": "GIT_LIMIT_EXCEEDED"}` with status 413. The same payload against `/api/git/compare` (as `before`) and `/api/git/index` produces the same non-standard code. A 5,001-ref source reaches `MAX_REFS` in the same way for strict routes.

- **Observed vs expected**
  - Observed: `HTTP 413`, `{"error": "objects limit exceeded: 20001 > 20000", "code": "GIT_LIMIT_EXCEEDED"}` for inventory/compare/index; identical oversized source returns `HTTP 200` with an `object_count_exceeded` issue for validate/integrity/explain/export/report/track.
  - Expected (per `_git_endpoint` and the API convention): all size failures report `PAYLOAD_TOO_LARGE` (as `_body` already does at `api.py:1269-1273`), or `VALIDATION_ERROR` if policy is uniform normalisation — in either case **one** stable code across all nine routes. No Git-specific code should appear on the generic HTTP envelope.

- **Minimal fix**
  Import the core limit error and normalise it in the decorator, e.g.:
  ```python
  from .git_model import ValidationError as GitValidationError
  from .git_model import GitLimitError as GitLimitErrorCore
  from .errors import PayloadTooLargeError

  @functools.wraps(handler)
  def wrapped(self, match, query, payload):
      try:
          return handler(self, match, query, payload)
      except GitLimitErrorCore as error:          # before GitValidationError
          raise PayloadTooLargeError(str(error)) from error
      except GitValidationError as error:
          raise ValidationError(str(error), field=error.field, detail=error.detail) from error
  ```
  Add a regression test that POSTs `MAX_OBJECTS + 1` objects to each of the nine routes and asserts a single standard `code` (and no `GIT_LIMIT_EXCEEDED` string). Existing `tests/test_git_api.py:194-198` only exercises the `_body` cap, which is why this slipped through.

### Observations (not defects; no change required)

- `web/views-git.js:51-62` allow-lists `name` and `identity`. Both are safe today: `identity` is an artifact stable-id hash and `name` is a Git ref name (`HEAD`, `refs/heads/main`), verified against live responses; they are **not** people/username fields. Core's people-field denylist (`git_reporting._PEOPLE_FIELDS`) is applied independently on export/explain/report, and `author`, `committer`, `username`, `root`, `author_name` etc. are rejected by `_reject_unknown_fields` / `_git_source` and scrubbed recursively (probe: no people values leaked in json/jsonl/csv/markdown/html; `columns=["username",...]` is filtered to `["oid", ...]`).
- `api_git_index`'s main payload (`index.by_key`) and `api_git_inventory`'s `classification` object are not among `SUMMARY`/`LISTS`/`FIELDS` rendered by `resultPanel` (`web/views-git.js:69-76,176-202`), so those operations show only `valid`/`totals` plus `issues`/`notes`. This is a display-fidelity gap, not a security or contract violation.
- `web/views-git.js:314` also registers `G.views.gitHistory` as an alias of `renderGit`; harmless, and there is still exactly one additive `G.NAV` item (`web/app.js:71`) and one script tag (`web/index.html:51`).

### Checks that passed

- Unknown-field rejection: top level (all nine routes), source level (`_GIT_SOURCE_FIELDS` excludes `root`, `author`, `committer`, `username`), index query filters (`_GIT_INDEX_QUERY_FIELDS`) — all → `400 VALIDATION_ERROR`.
- Body cap: all nine routes registered with `MAX_BODY_BYTES`; oversized body → `413 PAYLOAD_TOO_LARGE` (only the core-limit path in D1 differs).
- Module gating: every handler starts with `self._module("file-intelligence")` → `409 MODULE_DISABLED`; nav item `web/app.js:71` is filtered by `moduleEnabled` at `web/app.js:1693`; API and UI use the same module id.
- No case/schema mutation: `require_module` is a read-only `SELECT`; no `record_activity`, no migration; `SCHEMA_VERSION`/`MIGRATIONS` still 20 (`tests/test_git_api.py:133-135`).
- No network/execution: no `socket`, `subprocess`, `urllib`, `eval(`, `exec(` in the Git modules or `views-git.js`; the only `http://` in `api.py` is the local bind banner; `views-git.js` calls only same-origin `/api/git/*` paths.
- No XSS: `el()` uses `createTextNode` (`web/app.js:283-308`); `table`, `kvList`, `badge`, `inlineError`, `panel`, `tabs` all use text nodes; no `innerHTML`/`insertAdjacentHTML`/`document.write`/dynamic `href`/`src` in scope.
- No duplicate route registration: nine distinct `POST ^/api/git/...$` patterns at `garbage_intel/api.py:4170-4178`, each matching exactly one route (also asserted by `tests/test_git_api.py:109-135`).
- Escaping in core exports: `html.escape(..., quote=True)` for HTML, `_csv_safe_cell` formula guard, `_md_cell` escaping, `_scrub` people-field removal.

## Commands

```
cd "/home/pablo/Documentos/Projeto Padrão/Garbage"
python3 -m unittest tests.test_git_api tests.test_git_integration tests.test_web_surface -q
  -> Ran 28 tests ... OK
node --check web/views-git.js
  -> OK
git diff --check
  -> clean
python3 -m unittest tests.test_e2e -q          # extra: UI path/route consistency
  -> Ran 5 tests ... OK
```

Additional read-only HTTP probes (temporary DB in `tempfile.TemporaryDirectory()`;
no repository files touched):

```
POST /api/git/inventory  {"source":{"objects":{20_001 tiny base64 objects},"refs":{}}}
  -> 413 {"code":"GIT_LIMIT_EXCEEDED"}                      # D1
POST /api/git/compare    {"before":<same>,"after":{...}}
  -> 413 {"code":"GIT_LIMIT_EXCEEDED"}                      # D1
POST /api/git/index      {"source":<same>}
  -> 413 {"code":"GIT_LIMIT_EXCEEDED"}                      # D1
POST /api/git/inventory  {"source":{},"padding":"x"*(MAX_BODY_BYTES+16)}
  -> 413 {"code":"PAYLOAD_TOO_LARGE"}                       # expected baseline
POST /api/git/export     {"records":[{"username":"alice","author":"bob",
                           "nested":{"email":"e@x.test","user_name":"uniqueuser"},
                           "note":"<img src=x onerror=alert(1)>"}],"format":"html"}
  -> 200; no people values; "<img" escaped to "&lt;img"; CSV adds "'" before "=1+1"
```

## Recommendation

Do **not** sign off Fase B until D1 is fixed and a regression test is added. The fix is
local to `_git_endpoint` plus one import; it preserves read-only behaviour, body caps and
module gating. After the fix, re-run the three prescribed suites plus `node --check` and
re-probe the 20,001-object payload to confirm all nine Git routes return the same standard
error code. The observations above are optional follow-ups and do not block closure.
