# Stage 02 — debug agent D10 (dependency / import / architecture verification)

Scope: ETAPA 002 Git domain — 7 new modules `garbage_intel/git_{model,objects,refs,inventory,integrity,compare,reporting}.py`, 9 new test modules, `api.py` routes, `web/views-git.js`, 8 new docs. Committed baseline: `abfe90c` (`orchestra(stage02): close Git domain — 24 capabilities, 216 tests`). Also re-checked against the live working tree, which other Fase B agents were editing concurrently during this verification.

## Verdict

**PASS — no dependency, import or architectural regression attributable to ETAPA 002.** All three mandated commands exit 0 on both the committed and live tree. Every `git_*.py` module imports only the Python standard library plus sibling modules of the same package; there is no `db.py` import and no third-party module. All 7 modules import together in one interpreter and their shared result contract (`valid` / `issues` / `notes` / `totals` / `as_dict()`) holds deterministically on minimal in-memory sources. Schema version remains 20, `db.py` is untouched by the ETAPA 002 diff and no migration file was added. The committed Git suite is green (202 tests, OK, 1 skipped); the current live tree is also green (208 tests, OK).

Two non-blocking caveats are recorded below: one pre-existing-by-design representation gap between `git_integrity` and the filesystem reader, and a transient (already fixed) break introduced by concurrent uncommitted edits from other agents.

## Checks

| # | Check | Command / method | Result |
| --- | --- | --- | --- |
| 1 | Python byte-compile | `python3 -m compileall -q garbage_intel tests` | exit **0**, no output (re-run twice, both 0) |
| 2 | JavaScript syntax | `for f in web/*.js; do node --check "$f"; done` (node v26.13.1) | exit **0** for all 39 files |
| 3 | Whitespace / conflict markers | `git diff --check` (plus `git diff --cached --check`) | exit **0** both |
| 4 | Import audit | AST walk of all 7 `git_*.py`: every `Import`/`ImportFrom` classified | stdlib only (`__future__`, `typing`, `collections.abc`, `dataclasses`, `hashlib`, `json`, `re`, `os`, `copy`, `math`, `stat`, `struct`, `zlib`, `io`, `csv`, `html`) + intra-package (`.errors`, `.git_model`, `.git_objects`, `.git_refs`, `from . import …`). **Third-party: NONE. `db.py`: NONE.** Grep for `db|database|sqlite` returns only docstrings stating that no DB is used (`git_inventory.py:14,846`, `git_model.py:5`). Network/subprocess/`eval`/`exec` hits are only prose in offline-safety docstrings. |
| 5 | Cross-module contracts | One Python process: import all 7 modules, build a minimal valid Git blob source (framed object, zlib-compressed for the storage view; uncompressed for the decoded view), call `coerce_source`, `inventory_git`, `as_dict()`, `to_result()`/`as_contract_result`, and every verb in `git_objects`, `git_refs`, `git_integrity`, `git_compare`, `git_inventory`, `git_reporting` | 7/7 imports OK; `inventory_git` → `GitReport.as_dict()` keys `['catalog','issues','notes','objects','packs','refs','totals','valid','version']`, `valid=True`, deterministic on repeat; `to_result()` yields `git_model.Result` with the 4 shared keys; `read_objects`, `read_refs`, `validate_git`, `verify_git_integrity`, `compare_git_sources`, `detect_git_changes` all expose the 4 shared keys; `explain_git`/`export_git` consume the inventory dict directly. No exceptions, no cross-module name collisions. |
| 5b | Canonical filesystem source | Build a real `.git` dir in `TemporaryDirectory` (loose object + `refs/heads/main` + `HEAD`), pass the path to all 6 verbs | `inventory_git`, `validate_git`, `read_objects`, `read_refs`, `compare_git_sources` all `valid=True, 0 issues`; `verify_git_integrity` `valid=False, 1 issue` — see Regressions. |
| 5c | Test corroboration | Committed `HEAD` Git modules+tests loaded from git blobs in memory (no file writes) | `Ran 202 tests … OK (skipped=1)`. Live tree: `Ran 208 tests … OK`. |
| 6 | Schema guard | `db.SCHEMA_VERSION`, `len(db.MIGRATIONS)`, `git diff --name-status c37ae62..HEAD \| grep -i migrat`, `python3 -m unittest -q tests.test_db_version` | `SCHEMA_VERSION = 20`, `len(MIGRATIONS) = 20`, last migration `20`; **no migration/schema file in the ETAPA 002 diff**; `db.py` has no diff; 2 guard tests OK. |

## Regressions

**No committed dependency, import or architectural regression was found.** The ETAPA 002 diff is additive: it introduces a self-contained, stdlib-only Git domain with no changes to `db.py`, the migration ledger, route compatibility (`api.py` only adds `/api/git/*`), or the import graph of existing modules.

1. **Representation gap: `git_integrity` vs. the filesystem reader / object readers (design gap, non-blocking).** On a canonical filesystem source produced by `coerce_source`, `verify_git_integrity` reports `digest_mismatch` while every other verb accepts the same source. Root cause: `git_model._from_path` stores loose-object bytes verbatim (zlib-compressed), and `git_objects._inflate_bounded` / `git_inventory` decode them (`git_objects.py:192`, `git_model.py:543-547`); but `git_integrity.verify_git_integrity` hashes the stored bytes directly (`git_integrity.py:555-577`) and compares to the object id, which is the SHA-1 of the *decompressed* framing. `tests/test_git_integration.py:6-10` works around this with two hand-crafted views (*storage* compressed vs. *decoded* raw), and `docs/GIT_MODEL.md:28` / `docs/GIT_INTEGRITY.md:79,140` describe the decoded convention, so the two views are deliberate — but no single `objects` mapping satisfies both verbs, and filesystem mode is not one of them for integrity. Reproduced on committed and live tree. This is not a regression of pre-existing behavior (the Git domain is new) and does not affect dependency/import health.

2. **Transient break from concurrent Fase B edits (already resolved).** Mid-verification, uncommitted edits to `garbage_intel/git_model.py` (path-boundary hardening) and `git_refs.py` (tag inflation) briefly produced 8 runtime errors, including `NameError: name 'root' is not defined` at `git_model.py:565` (a `root` → `supplied` rename that missed `GitSource(root=root, …)`). The owning agents corrected them before this report was written: the current tree returns `Ran 208 tests … OK`, and `git_model.py:570` now passes `root=git_dir`. The 3 mandated checks were unaffected throughout (`compileall` cannot detect a runtime `NameError`). No action needed now, but it confirms that live-tree verification must be time-stamped against concurrent writers.

## Recommendation

- **Accept ETAPA 002** on the dependency/import/architecture axis. Nothing found requires blocking the stage.
- **Track item 1** as a documentation/contract decision: either make `verify_git_integrity` inflate loose objects before hashing (so filesystem sources verify), or explicitly document that integrity verification requires the *decoded* view and is not applicable to a raw filesystem `coerce_source` result. Add a test for the chosen behavior; do not change schema or imports.
- **Re-run the three mandated checks and the Git suite once more at the final audit**, since other agents are still committing to the working tree; verify that item 1's resolution does not reintroduce a third-party import or a `db.py` dependency.
- No files other than this report were modified; no `git add`/`git commit` was executed.
