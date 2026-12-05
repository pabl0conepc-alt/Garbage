# D08 — CTI bundle suite triage (ETAPA 004, Fase B)

## Verdict

**PASS (conditional / non-deterministic environment).** The final targeted run of all
`test_cti_bundle*.py` modules finished **289 tests, OK**. The first run of the same
command finished **251 tests, OK**. Intermediate runs failed with *different* failures
and *different test counts* (251 → 256 → 251 → 270 → 283 → 289) while sibling ETAPA 004
agents were continuously editing source and test files in this working tree during
execution (mtimes advanced every 1–5 minutes, e.g. `cti_bundle_integrity.py` at 11:49:26,
11:51:50 and 11:52:02; `cti_bundle_reporting.py` at 11:49:31, 11:50:00).

Every observed failure was re-checked in isolation after the corresponding edit landed and
**passed**. No real product bug was confirmed. No files were modified by this agent
(other than this report); no `git add`/`commit` and no full `discover` suite were run.

## Suite summary

Targeted command only: `python3 -m unittest discover -s tests -p 'test_cti_bundle*.py' -q`

| Run | Approx. time | Tests | Result | Notes |
|---|---|---|---|---|
| 1 | ~11:44 | 251 | **OK** | Clean baseline, 58.4 s |
| 2 | ~11:46 | 251 | FAILED (2) | reason-code mismatch; files mid-edit |
| 3 | ~11:48 | 256 | FAILED (1) | timestamp regex; `tee` hit disk quota |
| 4 | ~11:49 | 270 | FAILED (2) | integration `records` 4 vs 3 |
| 5 | ~11:51 | 283 | FAILED (2) | same integration assertion |
| 6 | ~11:52 | 289 | **OK** | 98.7 s, after sibling fixes |

Per-module test counts at the clean baseline (sum = 251):

| Module | Tests |
|---|---|
| `tests/test_cti_bundle_api.py` | 13 |
| `tests/test_cti_bundle_compare.py` | 34 |
| `tests/test_cti_bundle_integration.py` | 9 |
| `tests/test_cti_bundle_integrity.py` | 30 |
| `tests/test_cti_bundle_inventory.py` | 43 |
| `tests/test_cti_bundle_model.py` | 33 |
| `tests/test_cti_bundle_reader.py` | 28 |
| `tests/test_cti_bundle_reporting.py` | 61 |

These match the per-package counts recorded in `.orchestra/results/stage04-p01.md`
through `stage04-p09.md`; 38 later tests were added by sibling agents during this triage.

## Failure triage

### F1 — `test_tampered_bundle_fails_closed` reason codes (run 2) — TRANSIENT, resolved
- Where: `tests/test_cti_bundle_integration.py:720-723` (expected
  `["HEAD_MISMATCH", "BUNDLE_ID_MISMATCH", "CHAIN_MISMATCH"]`, observed `["", "", ""]`).
- Classification: transient mid-edit state of `garbage_intel/cti_bundle_integrity.py`
  (mtime 11:49:26). Isolated rerun after the edit:
  `python3 -m unittest tests.test_cti_bundle_integration.NegativeTests.test_tampered_bundle_fails_closed` → **OK**.
- Minimal fix: none. Do not change the test or the implementation.

### F2 — `test_no_scheduler_or_timestamps` (run 3) — TRANSIENT; latent test fragility
- Where: `tests/test_cti_bundle_reporting.py:638`,
  `self.assertNotRegex(blob, r"\d{4}-\d{2}-\d{2}T")` on the **whole** `track_cti` result.
- Observed: an ISO timestamp in the serialized blob while
  `garbage_intel/cti_bundle_reporting.py` was being rewritten (mtime 11:46:09 / 11:49:31).
  Current `track_cti` (lines 1571-1697) produces no wall-clock fields, and upstream hook
  stand-ins `_fake_compare`/`_fake_detect` (test lines 105-110) are timestamp-free.
- Classification: transient. Isolated rerun of
  `tests.test_cti_bundle_reporting.TrackingTests.test_no_scheduler_or_timestamps` → **OK**.
- Minimal fix (only if it recurs): scope the assertion to fields owned by `track_cti`
  (`notes`, `provenance`) instead of the entire JSON blob, or scrub hook-supplied values.
  No change needed now.

### F3 — `test_end_to_end_flow` (runs 4-5) — TEST DEFECT at the time, resolved by sibling edit
- Where: `tests/test_cti_bundle_integration.py:474-480` (assertion begins at 474;
  expected `{"records": 3, "valid_records": 3, ...}` at 476-477), with the fixture at
  lines 128-134 containing 3 `objects` plus `collections={"traffic": [_domain()]}`.
- Observed: `validation.totals` reported `records: 4, valid_records: 4`.
- Root cause: `garbage_intel/cti_bundle_integrity.py::_unpack` (lines ~471-486) had just
  been changed to merge `collections` records with `objects`, while the integration test
  (tightened at line 474 by another work package) still asserted 3. A genuine
  cross-package contract mismatch, but a moving target, not a stable bug.
- Classification: test defect / stale expectation *at that snapshot*. The integrity
  implementation was adjusted again at 11:52:02; the current fixture yields
  `validation.totals.records == 3`, `seal.count == 3`, `records_verified == 3` and the
  test now passes. Minimal fix at the time: align the expected counts in lines 476 and
  480 (and, if collections are intentionally counted, also lines 493, 496, 502).
  **No fix needed now.**

### F4 — `test_socket_guard_fails_on_any_network_use` (runs 4-5) — CASCADE, resolved
- Where: `tests/test_cti_bundle_integration.py:839`, which calls
  `EndToEndTests("test_end_to_end_flow").test_end_to_end_flow()`; traceback is identical to
  F3 and terminates at line 474.
- Classification: not an independent failure; it inherits F3. Both tests pass now.
- Minimal fix: none once F3 is aligned.

### F5 — harness I/O quirks — TRANSIENT ENVIRONMENT, no code impact
- `tee /tmp/opencode/d08_run3.log` printed `Cota da disco excedida` (disk quota exceeded).
  Shell output redirection (`cmd > file`) returns exit 120 with an empty file in this
  harness; piping to `grep`/`tail` works normally. `df -h /home` shows 428 G free, so
  this is a per-process/quota limit on temp output, not a test failure.
- Minimal fix: use pipes (`2>&1 | grep ...`) instead of redirection/`tee` when capturing
  output in this session.

## Commands

```bash
# Required targeted command (run repeatedly; final result OK, 289 tests)
python3 -m unittest discover -s tests -p 'test_cti_bundle*.py' -q

# Output capture workaround (redirection/tee are quota-blocked here)
python3 -m unittest discover -s tests -p 'test_cti_bundle*.py' -q \
  2>&1 | grep -v 'garbage-api:' | grep -E -A 12 '^(FAIL:|ERROR:|Ran |FAILED|OK)'

# Per-module test counts without executing tests
python3 - <<'PY'
import unittest, glob, os
for path in sorted(glob.glob('tests/test_cti_bundle*.py')):
    mod = __import__('tests.' + os.path.basename(path)[:-3], fromlist=['*'])
    print(os.path.basename(path), unittest.defaultTestLoader.loadTestsFromModule(mod).countTestCases())
PY

# Isolated rechecks of every observed failure (all OK after sibling edits)
python3 -m unittest tests.test_cti_bundle_reporting.TrackingTests.test_no_scheduler_or_timestamps -q
python3 -m unittest tests.test_cti_bundle_integration.NegativeTests.test_tampered_bundle_fails_closed -q
python3 -m unittest tests.test_cti_bundle_integration.EndToEndTests.test_end_to_end_flow \
  tests.test_cti_bundle_integration.NegativeTests.test_socket_guard_fails_on_any_network_use -q

# Context checks (read-only)
git status --short
git diff --stat
stat -c '%y %n' garbage_intel/*.py tests/test_cti_bundle*.py | sort -r | head
```

## Recommendation

1. Treat the targeted CTI bundle suite as **green** at the current snapshot, but do not
   treat any single run from this window as authoritative: the working tree was being
   mutated concurrently by other ETAPA 004 agents throughout the triage. Re-run the exact
   command once all sibling agents have finished and use that result for sign-off.
2. No source or test changes are justified by the failures observed here — all three
   failure families disappeared after the relevant sibling edits landed. Editing
   `test_cti_bundle_integration.py:474-480` or `test_cti_bundle_reporting.py:638` now would
   encode a stale contract.
3. If the `records 3 vs 4` mismatch reappears, resolve it once at the contract level:
   decide whether `collections` records count toward `validation.totals.records`, then
   update the integration assertions (lines 476, 480, 493, 496, 502) and the integrity
   implementation together in a single work package.
4. Keep using pipes rather than `>`/`tee` for output capture in this harness to avoid the
   exit-120/quota artifact.
