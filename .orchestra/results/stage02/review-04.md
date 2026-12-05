# R4 — ETAPA 002 (Fase C) status/doc consistency review

Reviewer: R4. Scope (read-only): `docs/implementation/FEATURE_STATUS.json`,
`MASTER_ROADMAP.md`, `STAGE01_AUDIT.md`, `PROGRESS.md`, `KNOWN_FAILURES.md`,
`docs/GIT_REPOSITORY.md`, `README.md`, `DEVELOPMENT_STATUS.md`, `.orchestra/dag.md`.
No scope file was modified; no `git add` / `git commit` was run. Reviewed against the
live working tree while other agents were still running suites and writing reports, so
the "Commands" section records when each observation was made.

## Verdict

**CONDITIONAL FAIL — 1 blocking finding (the documented test count cannot be confirmed
against a completed full-suite result, and is already stale by 21 discoverable tests),
plus 4 non-blocking documentation defects.** Everything else in scope is consistent:
732 capabilities with contiguous, unique IDs and 81 proposals each; valid statuses and
counts that match the roadmap; 24 Git capability rows in the JSON whose 48 symbol
citations resolve; the real route total (306) matches the `test_e2e` guard; and the DAG
is internally consistent (11/11 done, 0 failed). None of the defects indicates a code
or capability gap — they are stale document claims and citation drift.

## Defects

1. **BLOCKING — documented test counts do not match the current suite and no completed
   full-suite result exists.** `README.md:332`, `DEVELOPMENT_STATUS.md:11` (and
   `docs/TESTING.md:31`) all claim `4465 tests run, OK (5 skipped)` / `4460 executed
   and passed`, and `tools/check_test_count_docs.py` exits 0 because its baseline is
   *pinned* to 4465. However:
   - `.orchestra/results/stage02/full-suite.log` contains only HTTP request lines and
     `ResourceWarning`s (247 lines at 10:00); it has **no `Ran N tests ... OK (skipped=S)`
     summary line**. D04's report (`debug-04.md`) records that both long suite runs
     started at 02:03/02:06 were still running after ~7 h 50 m and that their summaries
     were never available, so 4465 was a **discovery-only count**, not a measured run.
   - That discovery count was taken before the debug pass landed. Today
     `unittest.defaultTestLoader.discover` finds **4486** tests, and commit `68de735`
     added exactly **21** `def test_` methods (verified by AST count on the git blobs:
     4370 → 4391; discovery: 4465 → 4486). The documented baseline is therefore stale
     by 21 relative to the final tree.
   - At 09:59–10:01 three further `python3 -m unittest discover -s tests -q` runs were
     still in flight and `full-suite.log` was truncated/rewritten by one of them, so a
     fresh authoritative result is not yet on disk. Re-measure once the host is quiet,
     then update the three docs **and** the guard's `MEASURED_RUN`/`MEASURED_SKIPPED`
     via `--expected N --skipped S` (or accept 4486/5/4483 if that is the real run).
     Do not simply bump the number because discovery says so — a real `Ran OK` line is
     required, and the `TemporaryDirectory` cleanup errors noted in the docs must be
     re-checked too.

2. **MEDIUM — `STAGE01_AUDIT.md` "Final status counts (post-correction, authoritative)"
   are stale.** Lines 1095–1099 claim existing 174 / partial 367 / planned 148 / rejected
   0 / needs_research 43. The authoritative `FEATURE_STATUS.json`, `MASTER_ROADMAP.md`
   status table, `PROGRESS.md:5` and `docs/GIT_REPOSITORY.md:119-123` all say
   **198 / 356 / 135 / 0 / 43**. The audit header snapshot (181/360/148/0/43) is
   explicitly labelled "Fase A snapshot before the 20 verified debug corrections", so
   it is not a defect; the closing section calls itself authoritative and is wrong
   because it never incorporated the 24 Git rows promoted to `existing`.

3. **MEDIUM-LOW — six stale function line numbers in `docs/GIT_REPOSITORY.md`.** The
   24-row closure matrix (12 verbs × 2 families) cites a real function and a real test
   per row; all 24 test citations resolve. Six function citations point into a signature
   or unrelated line instead of the `def` (each appears twice, once per family table):

   | Doc citation | Actual `def` line |
   | --- | --- |
   | `git_reporting.py:332` `explain_git` | 355 |
   | `git_reporting.py:554` `export_git` | 577 |
   | `git_reporting.py:699` `git_report_sections` | 722 |
   | `git_reporting.py:873` `track_git` | 896 |
   | `git_integrity.py:478` `validate_git` | 540 |
   | `git_integrity.py:505` `verify_git_integrity` | 567 |

   The 24 Git rows in `FEATURE_STATUS.json` are correct (48/48 symbol citations
   resolve). Two tools give false assurance here: `check_references.py` only tests
   file existence and line range (1308 refs, 0 missing, 0 out of range) and does **not**
   scan `GIT_REPOSITORY.md` or verify symbol names; `orchestra_refresh_citations.py`
   dry-run reports 0 changes for all four docs because the matrix uses paths relative
   to `garbage_intel/` while the script joins them against the repo root, so it silently
   skips every one of these citations. This matches R1's finding 1.

4. **MEDIUM — `PROGRESS.md` still says Fase B/C are in progress.**
   `PROGRESS.md:4` ("Fase B verification in progress") and `:15` ("Fase A complete,
   Fase B/C in progress") contradict `.orchestra/history.md`, which records Fase B
   complete (D01–D10 all done), Fase A complete, ETAPA 002 Fase A complete at 02:03,
   D08 citation sync at 02:17 and Fase C reviewers under way. The D04 audit line was
   added to the working tree at 09:58 but these two status lines were not updated.

5. **MEDIUM — `KNOWN_FAILURES.md` still contains stale "to-do" claims.** The document
   is titled "before ETAPA 002 changes", so the historical failure table is fine, but
   `Required action` (lines 19–23) still instructs the reader to assign Fase B debug
   agents and re-run the suite; line 27 says the e2e guard "expects 297 routes ...
   Update the expected count" (it is already 306 and the real total is 306); line 28
   says "P08 is fixing them" (P08 closed at 02:02 and D06/D08 fixed/git API is green).
   All five failure groups were fixed in `68de735`. Add a "resolved in ETAPA 002"
   section and mark these three passages as historical, so a reader does not re-do
   completed work.

Confirmed-correct items (no defect): 732 capabilities; every `proposal_count` = 81;
backlog IDs form an exact contiguous partition of 1..59292; statuses are only
`existing`/`partial`/`planned`/`needs_research` (0 `rejected`); JSON counts sum to 732
and match the roadmap table and all 534 open-queue rows (198 existing correctly absent
from the open queue); 24 Git rows = 12 + 12, all `existing`, with one function + one
test citation each; `test_e2e.py:173` expects 306 and `len(api.ROUTES)` is 306
(9 `/api/git/*`, 107 `/api/w3/*`, 26 GET / 81 POST handlers); `.orchestra/dag.md`
header 11 done / 0 failed matches its 11 task rows.

## Commands

| # | Command (read-only) | Result |
| --- | --- | --- |
| 1 | `python3 tools/check_references.py` | `refs=1308 missing=0 out_of_range=0`, exit 0 (does not check symbols or `GIT_REPOSITORY.md`) |
| 2 | `python3 tools/check_test_count_docs.py` | exit 0; all three docs agree at 4465/5 (pinned baseline, not a measured run) |
| 3 | Import `tools/orchestra_refresh_citations.py` and call `refresh()` on the 4 docs without writing | `0` changes in all four — `garbage_intel/`-relative paths are missed |
| 4 | Python: parse JSON, count caps/proposals/IDs/statuses, diff roadmap `- [status]` rows | 732 / 81 each / 1..59292 contiguous / 198-356-135-0-43 / 0 status mismatches / 534 open rows |
| 5 | Python: strict `def|class <symbol>` check at each cited line in `FEATURE_STATUS.json` (1252 citations) and in the 24 Git rows (48) | JSON: 97 loose-format false positives; **Git rows: 0 failures** |
| 6 | Python: same strict check on `docs/GIT_REPOSITORY.md` matrix (51 citations) | **12 failures = 6 stale function citations × 2 tables** (defects 3) |
| 7 | Python: `unittest.defaultTestLoader.discover('tests', pattern='test*.py', top_level_dir='tests')` + flatten | **4486** tests today (D04 measured 4465 before the debug pass) |
| 8 | `git diff abfe90c..68de735 -- tests/ | grep -c '^+.*def test_'` and AST count of test methods per commit | **21** new test methods; 4370 → 4391 (AST), matching 4465 → 4486 |
| 9 | `python3 -c "from garbage_intel.api import ROUTES; ..."` | `306` total, `9` Git, `107` W3, `107` distinct W3 handlers, 26 GET / 81 POST |
| 10 | `grep -rnE 'Ran [0-9]+ tests' .orchestra/results/stage02/*.log` | no matches; `full-suite.log` had no summary and was truncated at 09:59 |
| 11 | `grep -rniE 'fase [abc]|in progress|297 routes|P08 is fixing' <scope docs>` | found defects 4 and 5; no literal "Fase C pending" claim |
| 12 | `git status --short`, `ps aux | grep 'unittest discover'` | working tree still changing (other reviewers), three full-suite runs in flight at 09:59–10:01 |

## Recommendation

- **Hold the final "counts verified" sign-off** until a completed full-suite run writes a
  `Ran N tests ... OK (skipped=S)` summary to a stable log. Then update README,
  DEVELOPMENT_STATUS, `docs/TESTING.md`, `tools/check_test_count_docs.py` and
  `tests/test_check_test_count_docs.py` together with the measured numbers. Treat the
  4465→4486 delta as a re-measure task, not as proof that 4486/5 is correct.
- **Fix the four non-blocking defects** in the same bookkeeping pass: update
  `STAGE01_AUDIT.md` final counts to 198/356/135/0/43 (or add an explicit stage-02
  addendum); refresh the six `GIT_REPOSITORY.md` function lines; change `PROGRESS.md`
  status lines to "Fase A/B complete — Fase C review"; and mark the resolved sections of
  `KNOWN_FAILURES.md` as historical (route guard is 306, P08/D06 are closed).
- **Harden the two checkers**: make `check_references.py` verify the named symbol at the
  cited line and scan `docs/GIT_REPOSITORY.md`, and make `orchestra_refresh_citations.py`
  resolve `garbage_intel/`-relative paths (e.g. try `garbage_intel/<path>` when the
  repo-root path does not exist). Without this, the same drift will recur silently.
- Accept the ETAPA 002 Git implementation itself on the consistency axis; no code
  change is required from this review. No scope file was modified and no git command
  was run by R4.
