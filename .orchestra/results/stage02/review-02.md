# R2 — Final security & policy review of the Git domain (ETAPA 002 / Fase C)

Reviewer: R2 (Fase C). Read-only scope: all `garbage_intel/git_*.py`, `tests/test_git*.py`,
`docs/GIT_*.md`, `docs/GIT_REPOSITORY.md`, the Git routes in `garbage_intel/api.py` and the
Git UI in `web/views-git.js` / `web/index.html` / `web/app.js`.
No scope file was modified; no `git add` / `git commit` was run. (The fixes reviewed here
were committed by other agents in `68de735`; this report only reads the on-disk state.)

## Verdict

**PASS / COMPLIANT — ship-ready. No hard policy violation. Both D07 advisories and the D06 defect are confirmed fixed, present in code and covered by passing regression tests.**

Confirmation of the required fixes:

1. **D07-01 — gitdir containment (`GITDIR_ESCAPE`) — FIXED & TESTED.** `git_model.py`
   now resolves pointer targets with `os.path.realpath` and enforces
   `os.path.commonpath([boundary, resolved]) == boundary`:
   - `_within_boundary` (`git_model.py:345-357`) resolves both paths first, so `..` and
     symlinks cannot escape; `commonpath` `ValueError` fails closed.
   - `_assert_within` (`:360-366`) raises `ValidationError` with reason `GITDIR_ESCAPE`.
   - `_read_pointer` (`:369-391`) scopes a `gitdir:` target to the pointer's parent and
     calls `_assert_within` on the resolved target (absolute, relative and `..` targets all
     covered); reads at most `MAX_POINTER_BYTES + 1` and raises `GitLimitError` past that.
   - `_locate_git_dir` (`:394-412`) asserts the boundary for directory roots; `_from_path`
     (`:480-575`) adds defence-in-depth `_assert_within` checks on `objects/`, `refs/`,
     `HEAD` and `packed-refs`, and records the **resolved gitdir** as `source.root`
     (`:567-575`, `:570`), not the stale pointer path.
   - Tests: `tests/test_git_model.py::PointerConfinementTests` — 5 tests covering parent
     traversal, absolute-pointer escape, symlinked `.git`, symlinked `objects/`, and
     in-scope provenance update. All pass; the previously reported fixture defect (D05-B9,
     missing two-hex fanout directory) is fixed at `:401-415`. Escape tests also assert
     the filesystem tree is unchanged (`tree_snapshot` before/after).

2. **D07-02 — bounded zlib inflation (`TAG_INFLATE_LIMIT`) — FIXED & TESTED.**
   `git_refs.py` replaces unbounded `zlib.decompress` with `_inflate_object`
   (`:344-418`), which uses `zlib.decompressobj().decompress(pending, step)` with a
   step always bounded by the remaining `MAX_BYTES` budget, a hard cap of `MAX_BYTES`
   and a declared-size soft cap. `_InflateOverflow` is emitted on any ceiling breach,
   caught in `_peel_tag` (`:463-521`) as reason `CODE_TAG_INFLATE_LIMIT`
   (`:73`, `:489-500`, `:781`). The same function also fixes D05-B3 (off-by-one tag
   depth: loop `range(MAX_TAG_DEPTH + 1)`, `:479-482`). Test
   `tests/test_git_refs.py::SecurityTests::test_tag_object_inflation_is_bounded`
   (`:403-429`) feeds both a declared-size bomb and a hidden bomb (each < 64 KiB
   compressed, > 10 MB inflated) and asserts `valid=False`, exactly
   `{CODE_TAG_INFLATE_LIMIT}` and `peeled_oid is None`. Passes.

3. **No people / username / author fields anywhere — CONFIRMED.**
   - `GitSource` fields = `['root','objects','refs','packed_refs','packs']`;
     `Result` fields = `['valid','issues','notes','totals']` — no people field.
   - `git_compare.py` never reads commit/tag `author`/`committer` lines (`:644-645`,
     `:730`, `:766`); `git_inventory.py:338` discards object payloads that could carry
     identities; `git_reporting.py` scrubs via `_PEOPLE_FIELDS` denylist (`:132-136`) and
     `_scrub` (`:236-251`) across explain, export and report (`:344`, `:457`, `:609-614`,
     `:627`, `:750`, `:773`, `:805`).
   - All five export formats apply scrubbing; HTML cells use `html.escape(..., quote=True)`
     (`:663`, `:666`) and CSV/Markdown use formula guards (`_csv_safe_cell`, `:555`).
     Direct probe: `ALICE_SECRET`/`BOB_SECRET`/`charlie_secret`/`e@secret.test`/
     `nested_secret`/`deep_secret` injected at top and nested levels leaked in **0**
     of json / jsonl / csv / markdown / html outputs; `<img src=x onerror=...>` escaped in
     HTML and `=1+1` guarded in CSV/Markdown.
   - UI `web/views-git.js`: zero hits for `author|committer|username|user_name|email|
     person|people`. Its allow-list (`FIELDS`/`ALLOWED`, `:51-63`) contains `name`
     (a Git ref name) and `identity` (an artifact stable-id hash), neither a people field.
   - API: `test_nested_source_fields_are_allow_listed` confirms `root`, `author`,
     `committer`, `username` injected into a source are rejected with
     `400 VALIDATION_ERROR` and never echoed.

4. **No network / subprocess / exec — CONFIRMED.** AST scan of all seven `git_*.py`:
   imports are stdlib only (`__future__`, `collections`, `copy`, `csv`, `dataclasses`,
   `hashlib`, `html`, `io`, `json`, `math`, `os`, `re`, `stat`, `struct`, `typing`, `zlib`)
   plus intra-package modules — no `socket`, `urllib`, `requests`, `http`, `subprocess`,
   `pickle`, `yaml`, etc. No builtin `compile`/`eval`/`exec`/`__import__` call: every
   `compile` hit is `re.compile` of a fixed literal pattern. `os` usage is read-only
   (`fdopen`, `fspath`, `fstat`, `lstat`, `open`, `scandir`). `web/views-git.js` has no
   `fetch(`, `XMLHttpRequest`, `WebSocket`, `navigator.`, `new Function`, `innerHTML`,
   `outerHTML`, `document.write`, `eval(`, dynamic `import(`/`require(` or external URL.

5. **No symlink following & bounded reads — CONFIRMED.** `git_model._read_file`
   (`:452-468`) opens with `O_RDONLY|O_NOFOLLOW|O_BINARY|O_CLOEXEC`, verifies `S_ISREG`
   via `fstat`, reads `st_size + 1` bytes and emits `FILE_CHANGED` on a size mismatch;
   `_file_size` uses `os.lstat` + `S_ISREG`; `_walk_files` uses
   `is_dir/is_file(follow_symlinks=False)`; `_from_path` pre-checks counts and total
   bytes (`check_counts`, `check_bytes`) then enforces an incremental `charge()` bound
   (`:531-565`). Oversized pointer probe returns `GitLimitError` as expected.

6. **D06 — standard API codes & unknown-field rejection — FIXED & TESTED.**
   `api.py:100` now imports `GitLimitError`; `_git_endpoint` (`:393-417`) catches
   `GitLimitError` **before** `GitValidationError` and normalises to
   `PayloadTooLargeError` → `413 PAYLOAD_TOO_LARGE` (`:408-411`) and `ValidationError`
   → `400 VALIDATION_ERROR` (`:412-415`), with no `GIT_LIMIT_EXCEEDED` escaping the
   envelope. Regression `test_oversized_source_uses_standard_413_on_every_route`
   (`tests/test_git_api.py:200-221`) posts 20,001 objects (≈240 KiB, under the 1 MiB
   body cap) to all nine routes and asserts `(413, PAYLOAD_TOO_LARGE)` on each.
   `test_all_routes_reject_unknown_fields` (`:137-157`) asserts `400 VALIDATION_ERROR`
   on all nine routes; `test_nested_source_fields_are_allow_listed` (`:159-168`) and
   `test_export_route_escapes_and_omits_people_fields` (`:327`) cover source-level
   allow-listing and export scrubbing. Module gating still yields `409 MODULE_DISABLED`.

## Violations

**Hard violations: none.**

Non-blocking residual observations (already classified compliant by D06/D07; recorded
for the policy owner, not blockers):
- `web/views-git.js` calls the host app's pre-existing same-origin `api()` helper
  (`web/views-git.js:285`) to POST to its own `/api/git/*` routes. This is internal
  UI-to-backend transport, not a new external network dependency; D06 and D07 both
  examined and accepted this interpretation of "no network calls". If the policy is
  read as forbidding *any* HTTP call in any file, escalate to the policy owner.
- `D06` "display-fidelity" note: `index.by_key` and `inventory.classification` are not
  rendered by `resultPanel`; this is a UI completeness gap, not a security or contract
  violation.

## Commands

All run read-only from `/home/pablo/Documentos/Projeto Padrão/Garbage` (inline Python
and shell probes created no repo files; the only file written by this review is this
report).

1. Scope discovery: `git status --short`, `ls garbage_intel/git_*.py`, `ls docs/GIT_*`,
   read `.orchestra/tasks/stage02-p01..p11.md` and the D06/D07/debug-05 reports.

2. Fix confirmation by source read:
   - `garbage_intel/git_model.py:320-575` — containment, no-follow reads, bounded read,
     resolved-root provenance, `GITDIR_ESCAPE`.
   - `garbage_intel/git_refs.py:340-521` — `_inflate_object`, `_object_body`, `_peel_tag`,
     `CODE_TAG_INFLATE_LIMIT`.
   - `garbage_intel/api.py:390-417` — `_git_endpoint` normalisation; import at `:100`.
   - `tests/test_git_model.py:391-479`, `tests/test_git_refs.py:403-429`,
     `tests/test_git_api.py:137-221`.

3. AST static scan (inline Python over all 7 `git_*.py`): forbidden-import set →
   `NONE`; forbidden-call set (builtin compile/eval/exec/__import__, system/Popen/
   getaddrinfo/urlopen/etc.) → `NONE` after confirming all `compile` hits are
   `re.compile`; `os.*` uses = `fdopen, fspath, fstat, lstat, open, scandir` only.
   Output recorded inline in this review's Verdict §4.

4. People-field token scan over all `git_*.py`: 23 hits, all docstrings, reason-code
   vocabularies, the `_PEOPLE_FIELDS` denylist or explanatory notes — no emitted field.
   Dataclass field dump: `GitSource ['root','objects','refs','packed_refs','packs']`,
   `Result ['valid','issues','notes','totals']`.

5. UI scan:
   `grep -nE 'fetch\(|XMLHttpRequest|WebSocket|navigator\.|new Function|innerHTML|outerHTML|document\.write|eval\(|import\(|require\(|https?://' web/views-git.js`
   → `NO_MATCH`; people-token grep → `NO_MATCH`.

6. Socket guard + source scan:
   `python3 -m unittest tests.test_git_integration.NegativeTests.test_socket_guard_fails_on_any_network_use -v`
   → `Ran 1 test in 0.038s — OK` (patches `socket.socket`,
   `socket.create_connection`, `socket.getaddrinfo`, `urllib.request.urlopen`, runs the
   end-to-end flow, and source-scans all modules; canary proves the guard is active).

7. Fix-module suites:
   `python3 -m unittest tests.test_git_model tests.test_git_refs tests.test_git_api -q`
   → `Ran 72 tests in 73.077s — OK`.

8. Full Git suite:
   `python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting tests.test_git_api tests.test_git_integration -q`
   → `Ran 237 tests in 78.263s — OK`.

9. Export people-leak probe (inline, in-memory): five formats, 6 injected secrets,
   `PEOPLE LEAKS: NONE`; HTML escaping and CSV/Markdown formula guards verified.

10. Bounded pointer probe (inline, temp dir): 9000-byte `gitdir:` pointer →
    `GitLimitError bytes` (fails closed).

## Recommendation

**Accept ETAPA 002 (Fase C) Git domain as complete and compliant; no blocking change.**
The D07 advisories (gitdir containment, bounded zlib inflation) and the D06 API-code
defect are all resolved in code and locked in by passing regression tests; the socket
guard, no-people-field tests and supplied-bytes-never-executed test should remain
permanent CI guards. Keep the two non-blocking observations on record and, if policy
strictly forbids any HTTP call in any file, obtain a policy-owner ruling on the UI's
same-origin `api()` transport rather than treating it as a silent violation.
