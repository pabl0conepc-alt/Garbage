# ETAPA 004 (Fase B) — debug agent D09 — CTI domain security/policy audit

Agent: D09. Scope: `garbage_intel/cti_bundle_*.py` (6 modules), `tests/test_cti_bundle*.py`
(8 modules), `web/views-cti-bundle.js`, `docs/CTI_*.md` (10 files), and the CTI routes in
`garbage_intel/api.py`. Read-only audit: **no source, test, doc or config file was modified;
no `git add`/`git commit` was run.** The only file written by this agent is this report.

Concurrency caveat: other agents were editing `cti_bundle_inventory.py`,
`cti_bundle_reporting.py`, `cti_bundle_reader.py`, `cti_bundle_model.py` and
`tests/test_cti_bundle_integration.py` while this audit ran. All findings below were
re-probed against the final in-flight tree; see O3 and O4.

## Verdict

**PARTIAL FAIL — the network/subprocess/dependency/path-containment controls PASS, but the
people-field scrubbing policy FAILS on two output paths.**

| Control | Verdict |
| --- | --- |
| No network / PyMISP / live feeds | **PASS** (no network import or call in any production CTI module) |
| No subprocess / exec / eval / shell | **PASS** in production modules; test-only uses are guard/determinism harnesses |
| No external deps (stdlib only) | **PASS** |
| Read-only + bounded readers | **PASS** |
| Index-write path containment | **PASS** (`realpath` + `commonpath` + symlink reject + atomic temp write) |
| No attribution / no people correlation | **PASS** in code, docs and UI |
| All output paths scrub people fields (nested / aliased / padded / zero-width) | **FAIL** — V1, V2 |

## Violations

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| V1 | **Medium** (High before concurrent partial fix) | `garbage_intel/cti_bundle_reader.py` `_is_person_key` (`:~250`), `_jsonable` (`:~409`), `_note_person_fields` (`:~445`) | The reader now detects aliases via marker-substring matching (concurrent fix), but its normaliser is still only `str(key).lower().replace("-", "_")`. It does **not** strip zero-width characters or padding, and misses camelCase single words without a declared marker. Nested keys inside allowlisted "any" fields (`extensions`, `external_references`, `observable`, `granular_markings`, `kill_chain_phases`) therefore still leak `auth\u200bor`, `" user name "` and `firstName`. `_note_person_fields` uses the same predicate, so no diagnostic is emitted. |
| V2 | **Medium** | `garbage_intel/cti_bundle_model.py:556-601` (`coerce_bundle`) | The public normaliser returns objects that still carry `author`, `" username "`, `auth\u200bor`, and nested `owner`/`e-mail` keys. This contradicts the module docstring at `:18-20` ("its records contain no person, username or e-mail fields"). It is an unscrubbed output path; most final-report paths scrub separately, but the foundation does not. |

### V1 — live evidence (current tree)

Final probe against the concurrent partial fix: `_is_person_key` detects `author`,
`e_mail`, `contact_email`, `" owner "`, `userName`, `full-name`, but returns `False` for
`" user name "`, `auth\u200bor` and `firstName`. Feeding all of them as nested keys inside
`extensions` / `external_references` produced:

```
emitted extensions: {"x": {" user name ": "CANARYPERSON42",
                           "auth\u200bor": "CANARYPERSON42",
                           "firstName": "CANARYPERSON42"}}
```

with no `PERSON_FIELD_DROPPED` note. Exact/alias markers are now dropped, but the three
obfuscated spellings still pass. This remains inconsistent with
`cti_bundle_reporting.py:278-287` (`_people_key` / `_is_people_field`) and
`cti_bundle_inventory.py:510-529`, both of which strip non-alphanumeric separators
(zero-width included) and match compact/token forms.

### V2 — live evidence (current tree)

`coerce_bundle({"objects":[{"type":"indicator","author":C,"description":{"owner":C}}]})`
returns an object whose keys are `['type', 'author', 'description']` — the `author` key and
the nested `owner` survive intact.

### Observations (not counted as open violations)

- **O1 (low):** `cti_bundle_reader.py:924-928` withholds `name` for an `identity` with
  `identity_class == "individual"`, but keeps the generic `description` field. A probe
  emitted `{'type':'identity','identity_class':'individual','description':'CANARYPERSON42'}`
  with note `PERSON_FIELD_DROPPED: individual identity name withheld`. `description` is not a
  structured person field, so this is within the letter of the policy, but it is a
  person-object free-text path worth noting.
- **O2 (low, defence in depth):** `api.py:746-751` `_CTI_PEOPLE_FIELDS` omits `email`,
  `e-mail`, `contact`, `password`, and `:898` matches only `.strip().casefold()` (no
  zero-width/compact normalisation). The boundary accepted all of `email`, `e-mail`,
  `contact`, `auth\u200bor`, `" username "` in probes. No downstream leak was observed
  because allowlists/scrubbers still drop these keys, but the boundary is weaker than the
  documented "known people fields are rejected at the boundary" contract.
- **O3 (resolved during audit):** `cti_bundle_inventory.py` originally leaked nested person
  keys from allowlisted containers (`description`, `extensions`, `external_references`) into
  `inventory_cti`, `classify_cti`, `index_cti`, `by_field`, and the API-rendered index; padded,
  zero-width, aliased and exact variants all appeared. During this audit a concurrent change
  added `_jsonable(..., drop_person_keys=True)` (`:110-131`) and a normalising
  `_is_person_key` (`:510-529`), wired into `_project_record` (`:914`). Final re-probe:
  inventory/classify/index and the API-rendered index are **clean** for the same canary.
  Not listed as an open violation, but it should get a regression test (see Recommendation).
- **O4 (inflight):** a concurrent change to `cti_bundle_model.py` (tag escaping / limit
  accounting) and to `cti_bundle_reader.py` (marker-based `_is_person_key`) landed during this
  audit. V1 above was re-probed **after** those edits and is narrowed, not removed; V2 is
  unchanged by that edit. A later edit could change these conclusions — re-probe before
  closing the stage.

## Controls verified PASS (with evidence)

- **Forbidden imports / calls (AST + grep):** all 6 production modules import only stdlib
  (`copy`, `hashlib`, `json`, `os`, `re`, `math`, `stat`, `tempfile`, `pathlib`, `csv`, `html`,
  `uuid`, `io`, `itertools`, `collections`, `dataclasses`, `typing`, `datetime`, `errors`).
  Zero occurrences of `socket`, `requests`, `urllib`, `http`, `subprocess`, `pymisp`, `ssl`,
  `xmlrpc`, `websocket`, `boto3`, `eval`, `exec`, `os.system`, `Popen`, `urlopen` in production.
  The single `__import__` (`cti_bundle_reporting.py:161`, `_optional_import`) uses three
  hardcoded sibling module names (`garbage_intel.cti_bundle_inventory/_compare/_integrity`) —
  bounded, caller-independent, no external dependency.
- **Test-only forbidden imports are legitimate harnesses:** `tests/test_cti_bundle_integration.py`
  imports `socket`/`urllib.request` solely for `_NetworkGuard` (`:159-184`), which replaces
  `socket.socket`, `create_connection`, `getaddrinfo`, `urlopen` with raising stubs, plus a
  canary negative test (`:500-518`); `tests/test_cti_bundle_api.py` uses `http.client` +
  `threading` for an in-process loopback HTTP server (`:172,184`); `subprocess` in
  `test_cti_bundle_inventory.py:94` and `test_cti_bundle_reporting.py:646` runs
  `python3 -c` with fixed `PYTHONHASHSEED` for determinism probes. None execute caller data.
- **Socket guard run:** `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
  tests.test_cti_bundle_integration -v` → `Ran 9 tests in 0.417s / OK`, including
  `test_socket_guard_fails_on_any_network_use` and
  `test_every_file_write_is_inside_a_temporary_directory`. (HTTP 400/409/413 lines elsewhere
  are deliberate fail-closed assertions, not failures.)
- **No network in readers:** `cti_bundle_reader.py:586` and `cti_bundle_compare.py:114` use
  `open(..., "rb")`; `cti_bundle_integrity.py:472` uses `open(..., "r", encoding="utf-8")`;
  `cti_bundle_model.py:466-470` uses `os.open(..., rb)` with `lstat`/`fstat`; all read-only.
- **Path containment:** `cti_bundle_inventory.py:1543-1554` `_safe_path` resolves both paths
  with `realpath`, enforces `commonpath(base, target) == base`, rejects symlinks, and raises
  `PATH_ESCAPE`/`INVALID_FILE_TYPE`. `write_cti_index` (`:1557-1579`) caps bytes
  (`MAX_INDEX_BYTES`), writes via `mkstemp(dir=base)` and `os.replace`, with temp cleanup.
  No API route calls it (only tests do). `test_write_read_index_and_path_escape` covers the
  escape case.
- **Attribution / correlation:** `cti_bundle_compare.py:206-215,874-906,975-1060` excludes
  person object types and person fields from correlation endpoints; reporting neutralises
  causal vocabulary (`_CAUSAL_RE` / `_CAUSAL_NEUTRAL`, `:249-257`); docs (`CTI_BUNDLES.md:21-32`)
  and the web view (`views-cti-bundle.js:3-16,50-55`) state no network, no attribution, and
  use a closed `FIELDS` allowlist with literal API paths and no `fetch`/`eval`/raw HTML.

## Commands

All run read-only from `/home/pablo/Documentos/Projeto Padrão/Garbage` (Python probes with
`PYTHONDONTWRITEBYTECODE=1`):

1. `pwd && ls -la`; `find .orchestra/results -type f`; `glob` for `cti_bundle_*.py`,
   `test_cti_bundle*.py`, `views-cti-bundle.js`, `CTI_*.md` — scope discovery.
2. `grep -nE '^\s*(import|from)\s+(socket|requests|urllib|http|subprocess|pymisp|...)\b'
   garbage_intel/cti_bundle_*.py` → no forbidden imports.
3. `grep -nE '\b(eval|exec|system|popen|Popen|os\.system|urlopen)\s*\(' ...` → no matches.
4. AST scanner over 6 production + 8 test modules: enumerated every import, call, `open()`
   and `__import__`; classified open modes (prod read-only; write-mode `open` only in
   `test_cti_bundle_model.py` fixture setup under `tempfile.TemporaryDirectory`).
5. Canary probes: JSON bundles containing `author`, `" username "`, `auth\u200bor`,
   `created_by`, `full-name`, nested `owner`/`e-mail`/`creator`/`" user name "` inside
   allowlisted fields, and an `identity`/`individual` person object; fed to `coerce_bundle`,
   all four `read_*` entry points, `inventory_cti`, `classify_cti`, `index_cti`,
   `compare_cti_bundles`, `detect_cti_changes`, `correlate_cti_records`, `validate_cti`,
   `cti_digest`, `seal_cti`, `verify_cti_integrity`, `explain_cti`, `export_cti`,
   `cti_report_sections`, `render_cti_report`, `track_cti`; results serialised with
   `json.dumps(..., default=str)` and searched for the canary. Re-run after concurrent edits.
6. API-flow probe: `api._cti_bundle_value` → `inv.index_cti` → `api._cti_jsonable`; plus
   boundary-acceptance probes for five person-key spellings.
7. `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_cti_bundle_integration -v`
   → 9 tests, OK (socket guard + temp-dir write containment).
8. `git status --porcelain` and `git diff -- garbage_intel/cti_bundle_inventory.py
   garbage_intel/cti_bundle_reader.py garbage_intel/cti_bundle_model.py` — identified the
   concurrent fixes (O3, O4) and confirmed this agent made no source changes. Canary probes
   were re-run after each edit landed.

Not run: full `unittest discover`; any `git add`/`git commit`; any edit other than this report.

## Recommendation

1. **Finish V1 (reader):** the concurrent marker-based `_is_person_key` is a good step but
   still uses `lower().replace("-", "_")`. Replace that normalisation with the one in
   `cti_bundle_reporting.py:278-287` (remove zero-width and all non-alphanumeric separators,
   casefold, then match compact form and tokens); this closes `auth\u200bor`, `" user name "`
   and `firstName`. Keep the recursive application through `_jsonable` for **all** "any"
   fields, and apply the same predicate in `_note_person_fields` so withheld nested keys are
   reported. Align with `cti_bundle_inventory.py:510-529` so the three siblings share one
   matcher.
2. **Fix V2 (model):** either scrub person keys in `coerce_bundle` ( defence in depth at the
   foundation) or, if it must stay a transparent normaliser, correct the docstring at `:18-20`
   and add an explicit documented guarantee that every public report path scrubs. Prefer
   scrubbing, since the current claim is observable-false.
3. **Harden O2:** extend `api.py:746-751` `_CTI_PEOPLE_FIELDS` with `email`, `e-mail`, `mail`,
   `contact`, `password`, `token`, `api_key`, and normalise keys (zero-width/padding/compact)
   before the boundary check, matching the reader/reporting contract.
4. **Add regression tests** that put padded, zero-width, camelCase and aliased person keys
   **inside `extensions` / `external_references` / `description` containers** for the reader,
   inventory, model and API. Existing tests (`test_cti_bundle_inventory.py:208-229`,
   `test_cti_bundle_reporting.py::test_people_fields_omitted_in_every_format`) check only
   top-level exact keys, which is why V1 and the pre-fix inventory leak went undetected.
5. **Re-run** `python3 -m unittest discover -s tests -p 'test_cti_bundle*.py' -q` once the
   concurrent inventory/reporting edits settle, to attribute the final green result to the
   final tree state; keep the socket-guard integration test as the standing offline check.
