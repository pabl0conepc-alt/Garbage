# D07 — ETAPA 002 Git implementation: security-policy audit (read-only)

Audit agent: D07 (Fase B). Scope: `garbage_intel/git_*.py`, `tests/test_git*.py`,
`web/views-git.js`, `docs/GIT_*.md`, `docs/GIT_REPOSITORY.md`.
No file in scope was modified; no `git add`/`git commit` was run.

## Verdict

**PASS / COMPLIANT — no hard policy violation found; 2 low-severity advisories.**

| Policy clause | Result | Evidence |
| --- | --- | --- |
| No people/username search, profiling or correlation | PASS | No people fields in `GitSource`/`Result` (`garbage_intel/git_model.py:140-181`); `git_compare.py:644-645,730,766` intentionally skips `author`/`committer` lines; `git_inventory.py:333-339` discards object payloads; `git_reporting.py:130-136,216` strips people keys. Tests assert non-leakage (`tests/test_git_model.py:91`, `test_git_inventory.py:313`, `test_git_compare.py:70,93`, `test_git_reporting.py:141`, `test_git_integration.py:552-624`). |
| No breach / stealer data | PASS | No credential, token, wallet or stealer parsing anywhere in scope; only Git objects/refs/packs. |
| No unauthorized access | PASS with advisory D07-01 | All filesystem access is read-only; no symlink following; pointer-content redirection is not confined (see below). |
| No exploitation of third parties | PASS | Pure local parsing of supplied bytes; no external system touched. |
| No stealth collection | PASS | Every artifact is an explicit return value with reason codes/notes; no background or hidden collection. |
| No network calls | PASS | AST check: no `socket`, `urllib`, `requests`, `http` import or call in any `git_*.py`; `views-git.js` has no `fetch`, `XMLHttpRequest`, `WebSocket`, external URL or dynamic `import` (it uses the app's existing same-origin `api()` helper to POST to its own `/api/git/*` routes — internal UI transport, not a new network dependency). |
| No subprocess | PASS | No `subprocess`/`os.system`/`Popen`/`os.popen` import or call. |
| No execution of supplied bytes | PASS | No `eval`/`exec`/`compile` (except `re.compile`), `__import__`, `pickle`/`yaml.load`; object bytes are only hashed, inflated and parsed (`tests/test_git_integrity.py:366-385` verifies a malicious `__import__(...)` payload is inert). |
| Read-only adapters with bounds/audit/simulation | PASS with advisory D07-02 | `MAX_OBJECTS=20000`, `MAX_BYTES=10485760`, `MAX_REFS=5000`, depth caps; `GitLimitError` fails closed; deterministic `issue()` reason codes; read-only simulation over mappings/filesystem. |
| No new external dependency | PASS | Imports are stdlib only (`hashlib`, `json`, `re`, `os`, `zlib`, `struct`, `copy`, `dataclasses`, `csv`, `html`, `io`, `math`, `stat`) plus internal `.errors`/sibling modules. No dependency manifest changed in the stage-02 Git commits. |

Symlink handling is correct: `git_model._read_file` (`:421-437`) opens with
`O_RDONLY|O_NOFOLLOW|O_BINARY|O_CLOEXEC`, verifies `stat.S_ISREG` via `fstat`, reads
`st_size + 1` bytes and raises `FILE_CHANGED` on a size mismatch; `_read_pointer`
(`:341-360`) uses the same no-follow flags and caps input at 4096 bytes; `_walk_files`
(`:384-408`) uses `entry.is_dir/is_file(follow_symlinks=False)`; `_file_size`
(`:411-418`) uses `os.lstat` + `S_ISREG`. `_from_path` (`:449-527`) pre-checks counts
and total bytes, then enforces an incremental `charge()` bound while reading. No
write/open-for-write call exists in the filesystem branch.

Socket-guard experiment: passed (see `## Commands`), including a canary proving the
guard was active. Full integration suite: 9/9 tests pass.

## Violations

Hard violations: **none**.

Advisory findings (non-blocking, LOW):

1. **D07-01 — `gitdir:` pointer is not confined to the supplied source, and `root`
   provenance becomes stale.** `git_model._read_pointer` (`:341-360`) resolves the
   pointer target with `os.path.abspath(os.path.join(base, target))` without checking
   that the result stays under the analyst-supplied root; `_locate_git_dir`
   (`:363-381`) then accepts any directory containing `objects/`. `_from_path`
   (`:449-527`) keeps `root` as the original pointer path even though the bytes come
   from the redirected directory. Experiment: a temp `.git` file containing
   `gitdir: <outside>/case.git` caused `coerce_source()` to load a loose object from
   outside the supplied subtree, while `source.root` still reported the pointer path
   inside it. It is read-only and bounded, so it is not a hard policy breach, but it
   weakens "read-only adapter with audit" and conflicts with the containment claim in
   `git_refs.py:8-9`. Recommend resolving the pointer, verifying
   `os.path.commonpath([supplied_root, resolved]) == supplied_root`, failing closed
   with a reason code on escape, and recording the resolved gitdir as `root`.

2. **D07-02 — `git_refs._object_body` inflates with an unbounded `zlib.decompress`**
   (`garbage_intel/git_refs.py:325-328`). Input bytes are bounded by `git_model`, but
   a small highly-compressible payload can expand far beyond `MAX_BYTES` during tag
   peeling (`_peel_tag`, `:355-396`). The parallel readers are bounded
   (`git_objects._inflate_bounded`, `:192-227`; `git_inventory._decode_object`,
   `:358-368`). Recommend switching to `zlib.decompressobj().decompress(data,
   MAX_BYTES + 1)` with the same `_raise_limit` path, and adding a decompression-bomb
   test.

Non-issue checked explicitly: `web/views-git.js:285` calls the pre-existing app
`api()` transport with a POST to the app's own `/api/git/*` routes. The file has no
`fetch`, `XMLHttpRequest`, `WebSocket`, dynamic `import`, `eval`, `innerHTML` or
external URL; payloads are projected through a closed allow-list (`FIELDS`, `ALLOWED`)
with row/char caps. This is internal UI-to-backend transport, not external network
access or a new dependency. If the policy is read as forbidding *any* HTTP call in
any file, escalate to the policy owner — otherwise it is compliant.

## Commands

All run read-only from `/home/pablo/Documentos/Projeto Padrão/Garbage` (only temp
files under `tempfile.TemporaryDirectory` were created by the experiments).

1. Scope discovery: `glob` for `garbage_intel/git_*.py` (7 files),
   `tests/test_git*.py` (9 files), `web/views-git.js`, `docs/GIT_*.md` (8) and
   `docs/GIT_REPOSITORY.md`.

2. Keyword grep (pattern `socket|urllib|requests|subprocess|os\.system|eval|exec|
   pickle|__import__|author|username|person|email`) over all three file groups:
   44 hits in `git_*.py`, 61 in `tests/test_git*.py`, 1 in `views-git.js`, 33 in
   `docs/GIT_*.md`. Manual review of every hit: all are docstrings, policy notes,
   reason-code vocabularies, test assertions or fixtures — no live forbidden call.

3. AST verification (Python `ast` over all 7 `git_*.py`): imports only from
   `hashlib, json, re, os, zlib, struct, copy, dataclasses, collections, csv, html,
   io, math, stat, typing` plus `.errors`/sibling modules; no `socket`, `urllib`,
   `requests`, `http`, `subprocess` or `pickle` import. Suspicious call names were
   exclusively `re.compile` and `json.loads`. `os` is used in `git_model` (bounded,
   no-follow reads) and `git_integrity` (`os.PathLike`/`os.fspath` only).

4. JS check: `grep -nE 'fetch\(|XMLHttpRequest|WebSocket|navigator\.|new Function|
   innerHTML|outerHTML|document\.write|eval\(|import\(|require\(' web/views-git.js`
   → `NO_MATCH`.

5. Socket-guard experiment (inline copy of
   `tests/test_git_integration.py::_NetworkGuard`, patching `socket.socket`,
   `socket.create_connection`, `socket.getaddrinfo`, `urllib.request.urlopen`),
   exercising all 7 modules with the integration fixture. Output:

   ```
   flow OK: inventory=10 refs=4 objects=1 classes=10 queries=2 report_sections=2
   SOCKET GUARD ACTIVE DURING FLOW: no network call raised
   CANARY OK: guard blocks socket.socket -> network use is forbidden in Git integration tests
   VERDICT: guard experiment passed; no network use observed
   EXIT=0
   ```

6. Existing test: `python3 -m unittest tests.test_git_integration -v` →
   `Ran 9 tests in 0.629s — OK` (includes
   `test_socket_guard_fails_on_any_network_use`, which also source-scans the 7
   modules for forbidden imports and calls).

7. Filesystem containment experiment (temp dir only): supplied `.git` pointer →
   outside `.git`. Output: `resolved root: /var/tmp/d07_.../supplied/.git`,
   `is inside supplied tree: True`, `read objects from outside tree:
   ['1bb6925...']`, `inventory valid: True records: 2` — basis for D07-01.

8. Dependency check: `git diff --name-only c37ae62..HEAD | grep -Ei 'requirements|
   pyproject|setup\.py|setup\.cfg|Pipfile|poetry\.lock|\.lock$'` → `NO_MATCH`.
   `git status --porcelain` showed only `.orchestra/results/stage02/full-suite.log`
   as untracked; this report is the only file D07 wrote. (Other modified/untracked
   files appearing in later `git status` checks belong to concurrently running
   agents and are outside this audit's scope.)

## Recommendation

Accept the ETAPA 002 Git implementation for policy compliance: no blocking change is
required. Before the stage is closed, address the two advisories as small hardening
patches with regression tests: (1) enforce containment for `gitdir:` pointer targets
and record the resolved directory as `root` (`git_model.py:341-360,449-527`), and
(2) bound `zlib.decompress` in `git_refs._object_body` (`:325-328`) as the other
readers already do. Keep `test_socket_guard_fails_on_any_network_use`, the
no-people-field tests and the supplied-bytes-never-executed test as permanent CI
guards. Confirm with the policy owner that the web view's use of the app's own
same-origin `api()` transport is an accepted interpretation of "no network calls";
if not, route the Git screen through a non-HTTP in-app dispatch instead.
