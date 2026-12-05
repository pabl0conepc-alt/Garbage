# R3 — independent re-verification of D05/D06 fixes (ETAPA 002 / Fase C)

Scope (read-only): `garbage_intel/git_objects.py`, `git_integrity.py`, `git_refs.py`,
`git_reporting.py`, `git_model.py`, `api.py` and their tests. No source or test file was
modified; no `git add`/`commit` was run. Probe script and raw output are kept as evidence at
`.orchestra/results/stage02/review-03-probe.py` and
`.orchestra/results/stage02/review-03-probe-output.txt`.

## Verdict

**PASS — all 10 mandated fixes are real.** Every specified D05 bug (B1–B9) and the D06 API
defect (D1) was re-checked by (a) reading the fix, (b) running a hand-written adversarial
probe that reconstructs the original failing input, and (c) confirming a dedicated
regression test exists and passes. 33/36 probe assertions pass; the 3 failures are a
*new, narrower variant* of B4 that the fix did not close (see Remaining defects) — they do
not re-open the originally reported B4 input. The full Git suite is green (242 tests, OK).
One residual low-severity defect of the B4 class is reported below; it does not block the
10 fixes in scope.

## Per-bug verification

| Bug | Fix inspected (current file:line) | Adversarial probe — would fail before fix | Regression test | Status |
|---|---|---|---|---|
| **B1** cross-pack delta cycle | `git_objects.py`: `_ResolutionContext` 821–838 (shared `visited`, `max_depth`, `packs` keyed by `id(pack)`); `_resolve_pack_object` 856–937; `_resolve_pack_base` 940–991; `read_pack_entry` 1111–1128 | Two paired REF_DELTA packs (`a↔b`) at `max_depth=4`: no `RecursionError`, `valid=False`, `DELTA_CYCLE`. Second probe: 6-object delta chain across 3 packs at `max_depth=2` → `DELTA_DEPTH_EXCEEDED`, proving the budget survives the pack hop (old code restarted it per pack). | `test_git_objects.py:562,584,619` (cycle, shared budget, legitimate cross-pack base) | **FIXED** |
| **B2** digest over compressed bytes | `git_integrity.py`: `_looks_compressed` 214–224; inflater branch 623–650; declared-hash check 690–697 over `plain` | Real on-disk `.git`: source stores `78 9c…`; valid object verifies (`objects_verified=1`, no issues); tampered object's `actual` = `sha1(b"blob 8\0tampered")`, **not** `sha1(zlib bytes)`; declared SHA-256 over framed bytes verifies. | `test_git_integrity.py:478,492` (+ corrupt-zlib case at 506) | **FIXED** |
| **B3** tag depth off-by-one | `git_refs.py`: `_peel_tag` 463–521 (`range(MAX_TAG_DEPTH + 1)`, inspect-then-reject at 507) | Chain of exactly 8 tags → `valid=True`, `peeled=ffff…`, `tag_chain` length 8, no `TAG_DEPTH`; chain of 9 → `TAG_DEPTH`, `peeled=None`. | `test_git_refs.py:255` (`test_exactly_max_tag_depth_peels_and_one_more_is_rejected`) | **FIXED** |
| **B4** stale packed-ref peel | `git_refs.py`: `parse_packed_refs` 277–323 (`previous=None` on wrong-field-count/invalid-name/bad-oid paths; `previous = entry if normalised else None` at 322) | Original input (main, `bad name`, orphan `^`): `main.peeled=None`, `REF_MALFORMED: … orphan peel on line 3`. Narrower comment/blank-gap variant still misattributed — see Remaining defects. | `test_git_refs.py:188` (`test_skipped_packed_line_does_not_steal_the_next_peel_hint`, 2 cases) | **FIXED for reported input; residual variant open** |
| **B5** set/hash-seed determinism | `git_reporting.py`: `_ordered` 162–169, `_canonical` 172–184, `_clean_text` 224–233, `_scrub` 236–258 | JSON export renders `["alpha","mike","zulu"]` (no `{'`); `PYTHONHASHSEED=0,1,2,3,random` produce byte-identical export+`stable_id` output (all `dabc0169…`). | `test_git_reporting.py:341,349,353` (3 tests incl. subprocess seed loop) | **FIXED** |
| **B6** issue-order ties | `git_integrity.py`: `_sort_key` 193–205 (`stable_id` fingerprint), `_sorted_items` 258–260, ref loop 712–714 | `{"a\n","a "}` in both insertions → identical issues; two 300-char keys with identical clipped prefixes and different reasons → identical order both ways. | `test_git_integrity.py:314` (`test_clipped_key_ties_are_order_independent`) | **FIXED** |
| **B7** spurious trailing-data notes | `git_objects.py`: `_object_boundary` 841–853 (next indexed offset / trailer) used at 882, 904, 922 | Well-formed 3-object pack: all entries valid, zero `*_TRAILING_COMPRESSED_DATA` notes. Standalone loose object `zlib(frame)+b"GARBAGE"` still fails closed with `TRAILING_DATA` (strict check preserved). | `test_git_objects.py:541` (`test_multi_object_pack_has_no_spurious_trailing_data_notes`) | **FIXED** |
| **B8** bytes-like payloads | `git_integrity.py`: `_as_payload` 184–190 (bytes / bytearray / memoryview → `bytes`) used for objects and packs | `bytearray` object, `memoryview` object, `bytearray` pack value and `bytearray` declared hash all accepted; `validate`/`verify` valid; inputs byte-identical after calls. | `test_git_integrity.py:288` (`test_bytes_like_payloads_are_accepted_without_mutation`) | **FIXED** |
| **B9** test fixture layout | `tests/test_git_model.py`: `_make_gitdir` 401–415, fanout `os.makedirs` at 408 | Direct helper invocation creates `<gitdir>/objects/cc/cccc…` file; `PointerConfinementTests` (5 tests) pass in setup and assertion. | `test_git_model.py:391–479` (5 pointer-confinement tests) | **FIXED** |
| **D1** `GitLimitError` API normalisation | `api.py`: import at 100; `_git_endpoint` 393–417 catches `GitLimitError` → `PayloadTooLargeError` before `GitValidationError` | Live local HTTP server, 20,001-object payload (~240 KiB): all **nine** Git routes return `413 PAYLOAD_TOO_LARGE`; no `GIT_LIMIT_EXCEEDED` string in any response body. | `test_git_api.py:200` (`test_oversized_source_uses_standard_413_on_every_route`) | **FIXED** |

Probe summary: 33/36 checks pass. Every specified failing input passes; the 3 failures are
the additional B4 variant listed under Remaining defects.

## Commands

All commands run from `/home/pablo/Documentos/Projeto Padrão/Garbage`.

| # | Command | Result |
|---|---|---|
| 1 | `PYTHONPATH=. python3 .orchestra/results/stage02/review-03-probe.py` | 33/36 PASS — all specified inputs pass; 3 B4-variant failures; exit 1 by design (raw output saved) |
| 2 | `python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting -q` | `Ran 213 tests in 1.674s — OK` |
| 3 | `python3 -m unittest tests.test_git_api tests.test_git_integration tests.test_web_surface -q` | `Ran 29 tests in 65.475s — OK` |
| 4 | Full Git suite (union of 2+3): `python3 -m unittest tests.test_git_model … tests.test_web_surface -q` | `Ran 242 tests in 79.513s — OK` |
| 5 | Targeted regression run: 19 test ids/methods listed in the table above | `Ran 19 tests in 3.205s — OK` |
| 6 | `git status --short <six source files> tests/test_git_*.py` | empty — no audited file modified |
| 7 | Web fetch of `git/git@master:refs/packed-backend.c` (`next_record`) | confirms a `^` peel must immediately follow its ref line; comment/blank gap is not a valid peel in Git |

## Remaining defects

1. **LOW — residual stale `previous` across comment/blank lines in packed-refs (B4 class).**
   `git_refs.parse_packed_refs` (`git_refs.py:280–283`) resets `previous` on invalid ref
   lines but **not** on the `continue` path for empty lines or `#` comments. Repro
   (`review-03-probe.py`, B4 section):

   ```python
   packed = oid("1") + " refs/heads/keep\n# a comment\n^" + oid("3") + "\n"
   r = git_refs.read_refs(GitSource(packed_refs=packed))
   # observed: keep.peeled_oid == "3"*40, issues == []
   # expected: keep.peeled_oid is None and "orphan peel on line 3" issue
   ```

   The blank-line and comment+blank variants fail identically. Git's own parser consumes a
   `^` line only when it is the *immediately following* line (`next_record()` in
   `refs/packed-backend.c` sets `iter->pos = eol + 1` then checks `*iter->pos == '^'`), so
   this is a genuine misattribution, not a tolerated format extension. Minimal fix: add
   `previous = None` to the early-continue branch at `git_refs.py:282`. Non-blocking for
   the 10 mandated fixes — the originally reported invalid-name input is fixed — but it
   should be closed with a regression test before sign-off if B4 is meant to be fully
   resolved.

2. **Hardening note (not counted as a defect).** D05's minimal fix for B1 also suggested a
   defensive `except RecursionError` at `read_pack_entry`; it is absent. With the default
   `_DEFAULT_MAX_DEPTH = 32` and the shared visited set, neither a cycle nor a normal
   chain can recurse deeply enough to reach Python's limit, so the contract holds for all
   documented/default uses. Only an explicit caller-supplied `max_depth` of roughly
   ≥ 1000 with a matching acyclic chain could still raise; not reproduced and out of the
   reported scope.
