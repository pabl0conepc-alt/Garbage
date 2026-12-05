# R3 — Independent verification of ETAPA 003 (Fase C) debug fixes

Reviewer: R3 (independent reviewer subagent).

Scope (read-only): `garbage_intel/series_*.py`, `tests/test_series*.py`,
`.orchestra/results/stage03/debug-01.md` … `debug-07.md`.

This file is the only artifact produced. No repository file was modified and no
`git add` / `git commit` was executed by this review.

## Verdict

**PASS — all 43 product fixes are genuine.** The count reproduces exactly:
D01 (8) + D02 (10) + D03 (3) + D04 (14) + D05 (6) + D06 (2) = **43**.
D07 contains 5 test-hardening changes (not product fixes); those are also
genuine, confirmed by in-memory mutation testing: reintroducing each old weak
behaviour makes the strengthened test fail.

Every adversarial probe below asserts the **post-fix** behaviour and therefore
would have failed on the unfixed code. All probes passed. All 49 claimed
regression-test methods exist and pass. Every per-report targeted suite
reproduces the exact test count recorded in its debug report, and the combined
targeted series suite is green: **323 tests, OK**.

Environment note (only deviation from the prescribed method): `/tmp` (tmpfs)
was at quota — it held ~1.4 GB of other agents' data and even a one-byte write
failed with `Cota da disco excedida`. Probe scripts were therefore written to
`/var/tmp` (writable, disk-backed) and run with `PYTHONPATH=<repo>`.

## Per-report verification table

| Report | Fixes | Adversarial probes re-run (highest severity) | Probe result | Regression tests | Targeted suite |
| --- | --- | --- | --- | --- | --- |
| debug-01 (series_common/series_catalog) | 8 | **B1** bytes tag forged by mapping key (`canonical(b"\x00")` vs `{"__series_common_bytes__":"00"}` + digests); **B5** hash-seed-stable `series_id` (4 subprocess seeds + insertion order); **B6** 20 005-event wrapper JSON **text and bytes** truncation; **B8** overlapping duplicate groups (trio + chain); **B7** nested provenance allowlist | 5/5 PASS | 9/9 named methods exist and pass | 54 tests OK |
| debug-02 (series_index/series_validation) | 10 | **B2** `read_index` rejects `first_seen="garbage"` and a reversed window; **B3** `series_id` ignores `event_id`/provenance; **B5** NUL-byte path raises `ValidationError`; **B8** `reason_counts` reads the first `reason=` code; **B4** non-canonical `+00:00` index timestamps match `Z` query window | 5/5 PASS | 12/12 named methods exist and pass | 59 tests OK |
| debug-03 (series_integrity/series_classifier) | 3 | **B1** `{}`/`{"head":None}`/chain-only declarations fail closed with `HEAD_INVALID`; **B2** `algorithm="md5"` no longer hides an edit at index 2 (`CHAIN_MISMATCH`, `first_mismatch_index==2`); **B3** JSON text/bytes skip and truncation accounting for classifier | 3/3 PASS | 4/4 named methods exist and pass | 57 tests OK |
| debug-04 (series_explain/series_export) | 14 | **E1** caller id with causal phrases neutralised in statements/issues/notes; **E2** people fields + `set`/`bytes` scrubbed from `annotated_events`; **X3** Unicode-whitespace formula guard (`\u00a0=1+1` etc.); **X5** `max_text=8` clips in JSON/CSV/Markdown and sets `truncated` | 4/4 PASS | 14/14 named methods exist and pass | 50 tests OK |
| debug-05 (series_report/series_watch) | 6 | **F6** tampered history with deleted/blank/`None`/`12345`/`z*64` seal rejected; non-integer `run_count` raises `ValidationError`; **F3** CSV formula guard with leading whitespace; **F1** people-field key variants dropped; **F5** no Markdown line injection; **F2** opaque objects deterministic | 5/5 PASS | 8/8 named methods exist and pass | 71 tests OK |
| debug-06 (HTTP series API) | 2 | **D1** five malformed `seal` shapes all return `400 VALIDATION_ERROR` naming `seal` (no dropped connection); **D2** `declared_digest`-only verification returns `200 valid:true` for a match and `200 valid:false` + `HEAD_MISMATCH` for a mismatch | 2/2 PASS | 2/2 named methods exist and pass (run with normal `setUpClass`) | 22 tests OK |
| debug-07 (integration test hardening) | 0 product / 5 hardening | No silent skip (`@skipUnless` absent; test runs, 0 skips); route-table mutation, `query_series_index(limit)` mutation and escaping-`write_index` mutation each caught; socket-guard canaries armed and a broken-guard mutation caught | 5/5 caught | whole-suite strengthening; 4 named tests pass | 10 tests OK |
| **All** | **43** | **29 independent probes / mutation checks** | **all green** | **49/49** | **323 tests OK** |

## Commands and recorded output

Probe scripts (all under `/var/tmp`, run from the repo root); each exits 0 only
when every post-fix assertion holds:

```
PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d01.py
D01-B1 bytes-tag-forgery: PASS | {"__series_common_bytes__":"00"} {"___series_common_bytes__":"00"}
D01-B5 hash-seed-series-id: PASS | seeds 0,1,2,7 -> one identical id
D01-B6 wrapper-truncation: PASS | events=20000 skipped=5 truncated=True
D01-B8 duplicate-count: PASS | trio=2 chain=2
D01-B7 nested-provenance: PASS | {'provenance.system': 'alpha'}

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d02.py
D02-B2 invalid/reversed timestamps: PASS | reason=first_seen_invalid | reason=timestamp_order_invalid
D02-B3 content-identity-series-id: PASS
D02-B5 hostile-path: PASS | ValidationError index: reason=path_invalid detail=lstat: embedded null character in path
D02-B8 reason-counts: PASS | {'unknown_field': 1}

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d03.py
D03-B1 headless-seal-fail-closed: PASS
D03-B2 bad-algorithm-not-a-tamper-exemption: PASS | first_mismatch_index=2
D03-B3 json/bytes skip+truncate accounting: PASS

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d04.py
D04-E1 causal-language-neutralised: PASS
D04-E2 people/non-json-scrub: PASS
D04-X3 unicode-formula-guard: PASS
D04-X5 max-text-all-formats: PASS

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d05.py
D05-F6 state-seal-tamper-fail-closed: PASS
D05-F3 csv-formula-leading-whitespace: PASS
D05-F1 people-field-variants-dropped: PASS
D05-F5 markdown-line-injection: PASS

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d06.py
garbage-api: "POST /api/series/integrity HTTP/1.1" 400 -   (x5)
garbage-api: "POST /api/series/integrity HTTP/1.1" 200 -   (x3)
D06-D1 malformed-seal-400-envelope: PASS
D06-D2 declared-digest-only-verify: PASS

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_d07.py   # in-memory mutations only
D07-01 no-silent-skip: PASS | baseline test ran and passed, skips=0
D07-02 route-table mutation caught: PASS | failures=1
D07-04 limit mutation caught: PASS | failures=1
D07-02/05 containment mutation caught: PASS | failures=1
D07-03 socket-guard-canaries + mutation caught: PASS | failures=1

PYTHONPATH=<repo> python3 /var/tmp/r3_probe_extra.py   # adjacent-path checks
D01-B3 non-finite-identity: PASS | TIMESTAMP_INVALID + NON_FINITE_FLOAT, identity usable
D01-B4 extreme-offset: PASS | ValidationError, no raw OverflowError
D02-B4 noncanonical-time-window: PASS
D05-F2 opaque-determinism: PASS
```

Regression-test existence/pass verification (48 names; `deterministic_under_hash_seed`
resolves to two modules, so 49 instances):

```
PYTHONPATH=<repo> python3 /var/tmp/r3_regressions.py
claimed-regression-methods=46 matched-and-run=47
missing: none
failures/errors: none
skipped: none

python3 -m unittest \
  tests.test_series_api.SeriesApiTests.test_integrity_verify_rejects_malformed_seal_with_validation_error \
  tests.test_series_api.SeriesApiTests.test_integrity_verify_accepts_declared_digest_without_seal -v
Ran 2 tests in 4.120s
OK
```

Per-report suites and the full targeted series suite:

```
python3 /var/tmp/r3_run_suites.py
[D01 common+catalog]          rc=0 :: Ran 54 tests in 35.039s | OK
[D02 index+validation]        rc=0 :: Ran 59 tests in 5.920s  | OK
[D03 integrity+classifier]    rc=0 :: Ran 57 tests in 17.039s | OK
[D04 explain+export]          rc=0 :: Ran 50 tests in 2.712s  | OK
[D05 report+watch]            rc=0 :: Ran 71 tests in 2.692s  | OK
[D06 api]                     rc=0 :: Ran 22 tests in 9.840s  | OK
[D07 integration]             rc=0 :: Ran 10 tests in 18.077s | OK
[FULL targeted series suite]  rc=0 :: Ran 323 tests in 88.987s | OK
```

## Remaining defects

No genuine defect was found in any of the 43 fixes. Items below are coverage or
scope limitations, reported for completeness:

1. **Coverage gap — D04 E7 (note cap).** `series_explain.py:810-813` correctly
   detects overshoot, appends `OUTPUT_BOUNDED` and sets `truncated`; however no
   dedicated regression test exists because the current primitives emit only
   four notes. debug-04 explicitly acknowledges that E7 shares E6's bound
   assertion pattern. The fix is real but only indirectly covered.
2. **Coverage gap — D07-05 weak/ambiguous assertions.** Several strengthened
   assertions were not given new named tests. I verified them here by mutation
   instead (route/limit/containment/socket), rather than by name.
3. **Documented, accepted limitation — D02.** `series_index.write_index` does
   not `fsync` the parent directory after `os.replace`; this affects crash
   durability only and was deliberately left unchanged by debug-02.
4. **Out-of-scope edge cases — D03.** `classify_series_set` raises `KeyError`
   for a `SeriesReport` produced by `classify_series`, and a bare single event
   mapping is split into one row per field. Neither is a documented input shape;
   changing them would alter the public contract.
5. **Full `unittest discover` not run.** It is outside the assigned scope; the
   complete targeted series suite (12 modules, 323 tests) was run instead and
   passes.
6. **Concurrent working tree.** At review time the tree contained unrelated
   in-flight modifications by other agents (e.g. `garbage_intel/series_index.py`,
   `tests/test_series_index.py`, other review files). All probes and suites ran
   against that state; this reviewer changed none of it.

No repository file was edited by R3; no staging or commit was performed.
