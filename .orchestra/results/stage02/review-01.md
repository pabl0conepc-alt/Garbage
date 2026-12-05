# Stage 02 — reviewer R1 (Fase C): architecture & internal-consistency review

Scope (read-only): `garbage_intel/git_*.py` (7 modules), `tests/test_git*.py` (9 modules), `docs/GIT_*.md` + `docs/GIT_REPOSITORY.md`, `.orchestra/dag.md`, `.orchestra/history.md`. Reviewed against the live working tree; no file was modified and no `git add`/`commit` was run.

## Verdict

**PASS — the ETAPA 002 offline Git implementation is architecturally sound and internally consistent enough to accept. No finding is blocking.**

- **Shared contract honoured.** `GitSource`, `coerce_source`, the `MAX_OBJECTS`/`MAX_BYTES`/`MAX_REFS` bounds, `Result` (or a documented Result-shaped surface with `as_dict()`/`to_result()`), and `issue`/`reason`/`canonical`/`stable_id` are present and used across all seven modules. Caller data is copied and never mutated; argument errors fail closed (`TypeError`/`ValueError`/`GitLimitError`) and malformed *content* becomes reason-coded issues. The one notable divergence is item 2 below.
- **Layer boundaries clean.** Import graph is strictly one-way: `git_model` → readers (`git_objects`, `git_refs`) → verbs (`git_inventory`, `git_compare`, `git_integrity`) → `git_reporting` → API (`api.py` `/api/git/*`) → UI (`web/views-git.js`). No `git_*.py` module imports `db.py`, `sqlite3`, any third-party package, or a sibling at a higher layer; there are no cycles. `api.py` legitimately bridges the Git verbs to `db.py` for the host application — that is an API-layer concern, not a Git-domain dependency.
- **Capability closure holds.** All 24 rows of the `docs/GIT_REPOSITORY.md` matrix (12 verbs × Git-histórico / Integridade-Git) cite a real, exported function and a real test. Every cited function exists in its module's `__all__` and every cited test method exists and passes. All 12 verbs have read-only API routes and a corresponding UI surface. Acceptance criteria are testable.
- **Mandated commands green** (see Commands).

## Findings

1. **Stale function line numbers in `docs/GIT_REPOSITORY.md` closure matrix (medium-low, documentation accuracy).** The matrix states "Line numbers point at the `def` statement of each cited function/test as of ETAPA 002/P11." All 24 cited *test* lines are correct, but 6 of 16 cited *function* lines are now wrong:

   | Doc citation | Actual `def` line |
   | --- | --- |
   | `git_reporting.py:332` `explain_git()` | 355 |
   | `git_reporting.py:554` `export_git()` | 577 |
   | `git_reporting.py:699` `git_report_sections()` | 722 |
   | `git_reporting.py:873` `track_git()` | 896 |
   | `git_integrity.py:478` `validate_git()` | 540 |
   | `git_integrity.py:505` `verify_git_integrity()` | 567 |

   The doc was touched at 02:17 (after `git_reporting.py` at 02:11 and `git_integrity.py` at 02:13, which grew by +23 and +62 lines from later fixes), so the refresh did not reach these six entries. Function names, exports and tests are all correct — this is drift, not a capability gap. Fix by re-running the citation check after the final edits.

2. **`git_reporting` redefines `canonical`/`stable_id` with incompatible semantics (medium-low, cross-layer consistency).** `git_model.canonical()` returns a space-free JSON **string** using tags `__git_model_bytes__` / `__git_model_set__`; `git_reporting.canonical()` returns a **dict** using `__bytes__` and renders sets as sorted lists, and `git_reporting.stable_id()` hashes its own text form. Both are exported. Verified in one interpreter: `git_model.stable_id({'a':1}) == git_reporting.stable_id({'a':1})` is `True`, but for a value containing bytes and a set the two ids differ. Each layer is internally deterministic, so no correctness bug results, but a "stable id" is not comparable across the model/verb and reporting layers — e.g. the ids produced by `git_inventory._identity()` / `git_compare._fingerprint()` / `git_integrity` (shared helpers) are not the same namespace as those in `explain_git`/`track_git`/`git_report_sections`. Recommend either importing the shared helpers in `git_reporting` or documenting the separate id namespace explicitly.

3. **Unreachable fallback shims retain weaker contract semantics (low, maintainability).** `git_inventory`, `git_compare`, `git_integrity`, `git_objects` and `git_reporting` still carry "until `git_model` lands" `try/except` fallbacks. With the real `git_model` present these are dead code, but they encode divergent behaviour: `git_compare`'s fallback `stable_id()` prefixes `"sha256:"`, `git_inventory`'s `_SourceShim` bypasses filesystem coercion and bounds, and `git_reporting`'s fallback `coerce_source` is the identity function. `git_reporting` additionally catches broad `Exception` (not just `ImportError`) around the shared import, which could silently degrade to the shim if a real import error occurs. Recommend removing the shims or making them fail loudly now that T001 has landed.

4. **Over-general bound statement in `docs/GIT_REPOSITORY.md` (low, doc/behaviour nuance).** Line 92 says "Oversized sources and counts fail closed with `GitLimitError`." This is true for coercion and the reader/compare/inventory verbs, but `validate_git()`/`verify_git_integrity()` deliberately convert count/byte breaches into reason-coded issues (`object_count_exceeded`, `total_bytes_exceeded`) rather than raising — see `tests/test_git_integrity.py:281 test_limit_exceeded_is_reported`. The detailed doc may describe this; the summary overstates uniformity. Recommend qualifying the sentence.

Positive checks worth recording: no `git` subprocess, socket, scheduler, `eval`/`exec` or write-back path was found in the Git modules; reason codes are produced through `git_model.issue()`/`_issue()` helpers with stable syntax; duplicate/dangling refs, delta cycles/depth, tag cycles/depth and zlib bombs are all bounded and tested; no people/identity fields are emitted by any verb.

## Commands

| # | Command | Result |
| --- | --- | --- |
| 1 | `python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting -q` | `Ran 213 tests in 1.860s` — **OK** |
| 2 | `python3 -m compileall -q garbage_intel tests` | exit **0**, no output |
| 3 | Grep of `^(from\|import)` in `garbage_intel/git_*.py` | stdlib + `.errors`/`.git_model`/`.git_objects`/`.git_refs` only; **no `db.py`, no third-party**, no higher-layer import |
| 4 | `grep '^def …'` in `garbage_intel/git_*.py` + `grep '^    def test_'` in `tests/test_git*.py` | all 16 function citations and all 24 test citations in `GIT_REPOSITORY.md` resolve by name; 6 function line numbers stale (finding 1) |
| 5 | `python3 -c …` comparing `git_model` and `git_reporting` `canonical`/`stable_id` | divergence confirmed for bytes/set payloads (finding 2) |
| 6 | `grep 'git' web/` + `grep` of `api.py` Git routes/readme DAG/history | 9 read-only `/api/git/*` routes and `web/views-git.js` UI present; DAG shows 11/11 tasks done and history records 216 Git tests OK at Fase A close |

## Recommendation

- **Accept ETAPA 002 / Fase C.** None of the four findings blocks the stage; they are documentation/consistency cleanups.
- **Follow-ups (non-blocking):** (a) refresh the six function line numbers in `docs/GIT_REPOSITORY.md` after the final edit freeze; (b) decide and document one canonical/stable-id namespace, or alias `git_reporting.canonical`/`stable_id` to the shared helpers; (c) remove or harden the dead fallback shims (especially `git_reporting`'s broad `except Exception`); (d) qualify the `GitLimitError` statement in the repository doc to reflect the integrity verbs' issue-based reporting.
- Re-run the two mandated commands once more at the final audit if other agents are still editing the live tree. No source file was changed by this review.
