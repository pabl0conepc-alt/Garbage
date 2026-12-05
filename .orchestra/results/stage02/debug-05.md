# D05 — adversarial logic audit (ETAPA 002 / Fase B)

## Verdict

**Not ship-ready.** The implementation is broadly defensive and the shipping unit
tests originally passed (193 tests), but hand-crafted negative inputs exposed
**7 real logic bugs** (2 high, 4 medium, 2 low counting the test defect) that the
suite does not cover. Two of them violate explicit module contracts: a malformed
pack can raise an uncaught `RecursionError` ("a malformed stream never escapes as
an exception"), and `verify_git_integrity` reports false `digest_mismatch` for
every object of a real on-disk repository. Deterministic-output claims are also
broken in two independent code paths.

Note on concurrency: source and test files were edited by other agents **during**
this audit (mtime 02:07). The unbounded zlib inflate I found in
`git_refs._object_body` (probe E1, 12.58 MB from a 55 KB payload) was fixed
mid-audit by `_inflate_object()`; that finding is therefore **closed**, while all
findings below were re-verified against the final on-disk state. The final test
run fails with 5 errors caused by a concurrently introduced test-fixture defect
(B9), not by source logic.

Areas probed with **no bug found**: SHA-1/SHA-256 oid/layout mismatch handling
(wrong-length oid, wrong digest size, cross-hash pack checksum all fail closed),
`query_git_index` AND semantics / `ref:` prefix / uppercase oid filters, loose-ref
precedence over packed refs in `git_refs`, OFS_DELTA self-cycle and in-pack
two-object cycles, delta depth bounds within one pack, and input mutation
(deep-copy checks across all verbs).

## Bugs

### B1 — HIGH — cross-pack REF_DELTA cycle escapes as `RecursionError`
- **Location:** `garbage_intel/git_objects.py:995-1028`, especially the nested
  `read_pack_entry(...)` at `1016-1023`; per-call `chain` at `938-946`; exception
  catch at `1030-1036` (only catches `_Malformed`).
- **Failing input:** two paired packs in one source: pack A's index lists
  `a*40`; its object is a REF_DELTA whose base oid is `b*40`. Pack B's index
  lists `b*40`; its object is a REF_DELTA whose base oid is `a*40`. Call
  `read_pack_entry(idxA, packA, oid="a"*40, source=src, max_depth=4)`. Full
  builder in `debug-05-probe.py`, probe E2.
- **Observed:** `RecursionError: maximum recursion depth exceeded` escapes to
  the caller; no `PackEntry`, no reason-coded issue. Each nested call creates a
  fresh `chain` and restarts the depth budget at `max_depth=depth_limit`, so
  the cycle defeats both protections.
- **Expected:** `valid=False` with `DELTA_CYCLE` (or `DELTA_DEPTH_EXCEEDED`)
  issue, as for an in-pack cycle.
- **Minimal fix:** thread one shared `seen` set and a *remaining* depth through
  the recursive cross-pack resolution (internal helper taking
  `depth_limit - depth` and the outer `chain`), and add a defensive
  `except RecursionError:` at `1032` that emits `_Malformed("delta_depth_exceeded")`.

### B2 — HIGH — integrity verification hashes compressed bytes, not Git objects
- **Location:** `garbage_intel/git_integrity.py:555-561` (and the size check at
  `564-574`).
- **Failing input:** any repository coerced from disk:
  `git_model.coerce_source(<tmp>/.git)` stores loose objects as zlib bytes
  (verified: first bytes `78 9c ...`). Calling
  `verify_git_integrity(src)` on it. Probe E5.
- **Observed:** every object gets `reason=digest_mismatch`
  (`expected=<oid> actual=<sha1 of zlib bytes>`); `valid=False`.
- **Expected:** digest recomputed over the framed object
  (`b"<type> <size>\0" + body`), which is what the tests' `_object()` fixtures
  supply and what `git_objects.object_id()` defines.
- **Minimal fix:** before hashing, inflate values whose first bytes are a zlib
  header using a `MAX_BYTES`-bounded decompressor (reuse the pattern in
  `git_inventory._decode_object`, `git_inventory.py:358-368`); otherwise keep the
  plain framed form. Apply the same bytes to the declared-hash check at `581`.

### B3 — MEDIUM — annotated-tag depth bound is off by one
- **Location:** `garbage_intel/git_refs.py:474-510` (`for _ in range(MAX_TAG_DEPTH)`
  then unconditional `TAG_DEPTH` at `509`).
- **Failing input:** exactly `MAX_TAG_DEPTH == 8` tag objects chained
  `tag1 -> tag2 -> ... -> tag8 -> <existing commit>`, ref `refs/tags/t` -> `tag1`.
  Probe E3 (the 7-tag variant passes, proving the boundary).
- **Observed:** `TAG_DEPTH: ... tag chain exceeds bound`,
  `peeled_oid=None`, `valid=False`, although the chain terminates at a commit
  within the documented bound.
- **Expected:** `valid=True`, `peeled_oid=<commit>`, `tag_chain` length 8.
- **Minimal fix:** after the loop, re-check the final `current` once (if it is
  absent or not a `tag` object, return it) before appending `TAG_DEPTH`; or bound
  the loop at `MAX_TAG_DEPTH + 1` object lookups while allowing at most
  `MAX_TAG_DEPTH` tag hops.

### B4 — MEDIUM — stale `previous` attaches a `^` peel to the wrong packed ref
- **Location:** `garbage_intel/git_refs.py:279, 284-296, 305-307`.
- **Failing input:** packed-refs text
  `"1"*40 + " refs/heads/main\n" + "2"*40 + " refs/heads/bad name\n" + "^" + "3"*40 + "\n"`
  (the middle name is invalid because it contains a space). Probe E4.
- **Observed:** the invalid line is skipped but `previous` still points at
  `refs/heads/main`; the orphan `^` line is silently attached to it —
  `main.peeled_oid == "3"*40` and no `REF_MALFORMED`/orphan-peel issue for the
  `^` line.
- **Expected:** an `orphan peel on line 3` issue and no peeled oid on `main`.
- **Minimal fix:** set `previous = None` on every `continue` path for a
  non-peel line (invalid name, bad oid, wrong field count), or track the index of
  the last *appended* entry and require it to be the immediately preceding line.

### B5 — MEDIUM — set-valued fields break deterministic export and `stable_id`
- **Location:** `garbage_intel/git_reporting.py:154-178` (`_canonical`) and
  `215-235` (`_scrub`); neither handles `set`/`frozenset`.
- **Failing input:** `export_git({"objects": {"x": {"tags": {"alpha","beta","gamma","delta","epsilon"}}}}, format="json")` and `stable_id(<that set>)`.
- **Observed:** values fall through to `repr`/`str(set)`, so output embeds
  `"{'gamma', 'beta', ...}"` and the digest differs for every `PYTHONHASHSEED`
  (0/1/2/3 produced four different `stable_id`s). Probe E7 plus the seed loop.
- **Expected:** sorted, seed-independent canonical output.
- **Minimal fix:** add a `set/frozenset` branch returning a sorted list of
  canonicalised members in both helpers (and keep the existing recursion bounds).

### B6 — MEDIUM — `git_integrity` issue order depends on input insertion order
- **Location:** `garbage_intel/git_integrity.py:204-206` (`_sorted_items`),
  consumed by the object/ref/pack/packed-ref loops at `276, 300, 322, 340`.
- **Failing input:** `validate_git({"objects": {}, "refs": {"a\n": "bad1", "a ": "bad2"}})` vs the same mapping with reversed ref order. Probe E9.
- **Observed:** `_clip()` collapses both keys to `"a "`, so the sort is a tie and
  issue order follows input order:
  `['ref[a ]: reason=ref_name_invalid', 'ref[a ]: ...detail=bad2']` vs
  `['ref[a ]: ...detail=bad2', 'ref[a ]: reason=ref_name_invalid']`.
- **Expected:** byte-identical `issues` for any permutation of the input.
- **Minimal fix:** make the key total, e.g.
  `key=lambda item: (type(item[0]).__name__, _clip(item[0], MAX_KEY_CHARS), repr(item[0]))`.

### B7 — LOW — false `*_TRAILING_COMPRESSED_DATA` notes on every normal packed object
- **Location:** `garbage_intel/git_objects.py:979-981` (also `958` and `973` for
  deltas), with `unused_data` returned by `_inflate_bounded` at `227`.
- **Failing input:** a well-formed 3-object v2 pack; resolve each object by oid.
  Probe E10.
- **Observed:** all three entries carry
  `OBJECT_TRAILING_COMPRESSED_DATA: offset=<n>` even though the "trailing"
  bytes are simply the next packed object.
- **Expected:** no note for a valid pack; the note should indicate genuinely
  unexpected bytes.
- **Minimal fix:** in pack context use `consumed` to advance the cursor and only
  emit the note when the remaining bytes are not a plausible next object
  header (keep the current strict check for standalone loose objects).

### B8 — LOW — `validate_git` rejects bytes-like values that `coerce_source` accepts
- **Location:** `garbage_intel/git_integrity.py:281` and `352` (also pack values
  at `352`); contrast `git_model.py:228-233` (`_as_bytes`).
- **Failing input:** `validate_git({"objects": {<valid sha1 oid>: bytearray(b"blob 1\0x")}, "refs": {}})`. Probe E6.
- **Observed:** `reason=object_value_invalid detail=bytearray`, while
  `coerce_source` converts the same value to `bytes` successfully.
- **Expected:** identical treatment of `bytes`, `bytearray` and `memoryview`
  across the domain.
- **Minimal fix:** in `_validate_fields`, normalise bytes-like values with
  `bytes(value)` before the `isinstance(value, bytes)` check (or route
  GitSource/Mapping inputs through `coerce_source` too).

### B9 — TEST DEFECT — new pointer-confinement tests fail in their fixture
- **Location:** `tests/test_git_model.py:401-407` (`_make_gitdir`).
- **Failing input:** running the required unittest command after the concurrent
  edit; 5 tests in `PointerConfinementTests` error during setup.
- **Observed:** `FileNotFoundError` opening
  `<tmp>/.../objects/cc/cccc...` — the helper creates `objects/` but not the
  two-hex fanout directory.
- **Expected:** fixtures build successfully so the escape checks actually run.
- **Minimal fix:** add
  `os.makedirs(os.path.join(objects, oid[:2]), exist_ok=True)` before `open()`.

### Closed during the audit (recorded for completeness)
- Unbounded `zlib.decompress()` in `git_refs._object_body` (formerly line 327):
  54,935 compressed bytes expanded to 12,582,925 bytes (> `MAX_BYTES`) with no
  limit. Replaced by `_inflate_object()` (`git_refs.py:321-430`), which now emits
  `TAG_INFLATE_LIMIT`. Re-probe passes.

## Commands

Baseline (before concurrent edits):

```
python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting -q
Ran 193 tests in 0.855s — OK
```

Final run (after concurrent edits; 5 errors are B9 fixture errors):

```
python3 -m unittest tests.test_git_model tests.test_git_objects tests.test_git_refs tests.test_git_inventory tests.test_git_compare tests.test_git_integrity tests.test_git_reporting -q
Ran 199 tests in 0.958s — FAILED (errors=5)
ERROR: test_absolute_pointer_escape_is_refused / test_in_scope_pointer_updates_provenance /
test_parent_traversal_pointer_is_refused / test_symlinked_gitdir_escape_is_refused /
test_symlinked_objects_dir_escape_is_refused (all FileNotFoundError in _make_gitdir)
```
Full log: `.orchestra/results/stage02/debug-05-unittest.txt`.

Hand-crafted negative experiments (read-only, no git subprocess):

```
cat > .orchestra/results/stage02/debug-05-probe.py   # full script kept as evidence
PYTHONPATH=. python3 .orchestra/results/stage02/debug-05-probe.py
```
Output: `.orchestra/results/stage02/debug-05-probe-output.txt`. Summary:

```
E1 zlib bomb                 -> PASS (fixed by another agent mid-audit)
E2 cross-pack delta cycle    -> FAIL: RecursionError: maximum recursion depth exceeded
E3 tag chain of 8            -> FAIL: TAG_DEPTH, peeled=None; chain of 7 passes
E4 stale packed-refs peel    -> FAIL: main.peeled=3333...; no orphan-peel issue
E5 filesystem loose object   -> FAIL: reason=digest_mismatch on a valid object
E6 bytearray object value    -> FAIL: reason=object_value_invalid
E7 set-valued field          -> non-deterministic str(set) in export
E8 query_git_index filters   -> PASS for ref=/key+oid AND / ref: prefix
E9 integrity issue order     -> FAIL: two inputs, two different orders
E10 3-object pack            -> FAIL: spurious OBJECT_TRAILING_COMPRESSED_DATA on all 3 objects
```

Seed check for B5:

```
for seed in 0 1 2 3; do PYTHONHASHSEED=$seed PYTHONPATH=. python3 -c "... stable_id({'alpha','beta','gamma','delta','epsilon'}) ..."; done
0 0a29f3bf...  1 8c058d5d...  2 93a0ad79...  3 711c3e1a...   # four different ids
```

B6 one-liner:

```
PYTHONPATH=. python3 -c "from garbage_intel import git_integrity as gi; a={'objects':{},'refs':{'a\n':'bad1','a ':'bad2'}}; b={'objects':{},'refs':dict(reversed(list(a['refs'].items())))}; print(gi.validate_git(a).issues==gi.validate_git(b).issues)"  # False
```

## Recommendation

1. Fix B1 and B2 first — they break the "malformed input never escapes" and
   "offline verification works on a supplied repository" contracts.
2. Fix B3 and B4 next (small, local changes in `git_refs.py`); add regression
   tests for exactly `MAX_TAG_DEPTH` tags and for an orphan `^` peel after a
   skipped ref line.
3. Fix B5/B6 to honour the deterministic-output promise; a
   `PYTHONHASHSEED`-varying regression test is cheap for B5.
4. Treat B7/B8 as cleanup, and fix B9's fixture so the required test command is
   green again.
5. Because several files changed while this audit ran, re-run this probe script
   and the full suite once the other agents finish editing before closing the
   stage; B1–B8 were all re-verified on the final snapshot used here.
