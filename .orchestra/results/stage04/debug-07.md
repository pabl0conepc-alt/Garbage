# ETAPA 004 (Fase B) — debug agent D07 — read-only audit of CTI status bookkeeping

Agent: D07. Scope (report only): `docs/implementation/FEATURE_STATUS.json`,
`MASTER_ROADMAP.md`, `PROGRESS.md`, `STAGE01_AUDIT.md`, `KNOWN_FAILURES.md`,
`docs/CTI_BUNDLES.md`, `README.md`, `.orchestra/dag.md`, `.orchestra/history.md`,
plus the four route-guard tests and `tools/check_references.py`.

**No project file was modified; no `git add`/`git commit` was run.** The only file
written by this agent is this report.

## Verdict

**CONDITIONAL — 3 of 4 confirmations pass; one blocking documentation defect
(stale `PROGRESS.md`) prevents an unconditional "ETAPA 004 closed" claim.**

| # | Confirmation | Result |
|---|---|---|
| 1 | 732 capabilities, contiguous IDs, 81 each, counts 240/321/131/0/40 | **PASS** |
| 2 | 33 open CTI rows now `existing`, citations resolve to real symbols | **PASS** (coverage caveat below) |
| 3 | DAG 10/10 done; `PROGRESS.md` reflects ETAPA 004 closure | **PARTIAL** — DAG PASS, `PROGRESS.md` FAIL |
| 4 | Route guards expect 324 and match `len(api.ROUTES)` | **PASS** |

The underlying implementation/status bookkeeping is sound: every CTI row, count
and route guard is correct. The defect is purely that the human-facing progress
and history docs were not advanced when ETAPA 004 closed.

## What was verified

### 1. Capability inventory and counts — PASS

- `FEATURE_STATUS.json` has **732** capability rows across **61 categories × 12
  rows** each.
- Every row has exactly **81** `backlog_ids`; total = 59,292 unique IDs, forming
  the contiguous range **1…59,292**, and each row's ID list is itself contiguous.
- `FEATURE_STATUS.json` `counts` = `{existing: 240, partial: 321, planned: 131,
  rejected: 0, needs_research: 40}`; recomputed counts from the rows match
  exactly, and match the `MASTER_ROADMAP.md` status table (lines 15–19) and the
  T010 history entry (`33 rows closed (240/321/131/40)`).

### 2. CTI closure — PASS

- CTI categories: STIX/TAXII 12 rows, MISP 12 rows, OpenCTI 12 rows = **36 CTI
  rows, all `existing`**. Of these, **33 were the open rows** (STIX/TAXII 11,
  MISP 12, OpenCTI 10) and **3 were already `existing`** (STIX/TAXII
  `inventariar`, OpenCTI `exportar`, OpenCTI `gerar relatório`), which keep their
  original line-range citations.
- `docs/CTI_BUNDLES.md` matrix lists exactly the 33 moved rows with a "Before"
  status of 27 `partial` + 3 `planned` + 3 `needs_research`; moving those to
  `existing` reproduces the roadmap delta exactly
  (207+33=240, 348−27=321, 134−3=131, 43−3=40).
- `tools/check_references.py` → `refs=1250 missing=0 out_of_range=0`, exit 0.
- **Coverage caveat:** the 33 moved rows use a `` `file` `symbol` `` citation
  style (no `path:line`), which `check_references.py` does **not** validate. An
  independent AST-based check of **167 symbol citations across 18 distinct
  cited files** found every function/class/test symbol defined in its cited
  file, except one false positive: `types` cited for
  `garbage_intel/modules/taxii.py` in the row `STIX/TAXII — inventariar`. That
  token is a return-dict key/local variable at `taxii.py:347` and `taxii.py:353`
  ("with total/`types`"), not a claimed function — not a defect. All 33 CTI
  citations therefore resolve to real symbols.

### 3. DAG and progress docs — DAG PASS, `PROGRESS.md` FAIL

- `.orchestra/dag.md`: `total_tasks: 10`, `completed: 10`, `failed: 0`; all ten
  rows (T001–T010) marked `done`. **PASS.**
- `docs/implementation/PROGRESS.md` is stale and does **not** reflect ETAPA 004
  closure:
  - line 4: `Current stage: 003 — Anomalias domain closed (Fase A/B done, Fase C review in progress)`
  - line 5: `Capabilities: 207 existing / 348 partial / 134 planned / 0 rejected / 43 needs_research` (pre-CTI counts)
  - line 6: `Stage 01: complete; Stage 02: complete; Stage 03: Fase C in progress`
  - line 15: `| 003 | Anomalias (9 caps) | Fase C in progress |`
  - line 16: `| 004 | STIX/TAXII + MISP + OpenCTI (33 caps) | planned |`
  - Its `Last update: 2026-11-30T14:06:54+00:00` is later than the last ETAPA
    004 task (`[11:39]`, `history.md`), so the timestamp does not excuse the
    stale content.
- `.orchestra/history.md` ends at `[11:39] T007 — done` (line 134). Unlike
  ETAPA 002 and 003, it has **no** explicit `ETAPA 004 Fase A/B/C complete` or
  closure entry; the closest is `[11:38] T010 ... 33 rows closed
  (240/321/131/40)`. Minor bookkeeping gap.

### 4. Route guards — PASS

- Live `len(api.ROUTES)` = **324**; breakdown 190 pre-existing + 107 W3 + 9 Git
  + 9 séries + 9 CTI = 324.
- All four guards assert `324` and all four tests pass:
  - `tests/test_e2e.py:173` — `FrontendContractTests.test_route_catalogue_includes_all_107_w3_routes` → ok
  - `tests/test_cti_bundle_api.py:240` — `CtiBundleApiTests.test_routes_are_additive_post_only_and_registered_once` → ok
  - `tests/test_api_routes_improvements.py:67` — `ApiRoutesImprovementTests.test_route_catalogue_stays_at_324_routes` → ok
  - `tests/test_w3_24c.py:373` — `GapClosureTests.test_string_paths_are_read_for_api_and_route_extraction` → ok

## Defects

1. **D07-01 (P1 — blocking for the closure claim).** `PROGRESS.md` is stale: it
   still reports stage 003 as "Fase C in progress", stage 004 as "planned", and
   the pre-CTI count set 207/348/134/0/43. This directly contradicts
   `MASTER_ROADMAP.md`, `FEATURE_STATUS.json`, `.orchestra/dag.md` (10/10 done)
   and the ETAPA 004 closure in `docs/CTI_BUNDLES.md`. Update to stage 004
   closed / counts 240/321/131/0/40.

2. **D07-02 (P2 — documentation).** `.orchestra/history.md` has no ETAPA 004
   closure entry; it stops at `[11:39] T007 — done`. Append an explicit
   `ETAPA 004 … complete — 10/10 tasks, 33 CTI rows closed` line for parity with
   ETAPA 002/003.

3. **D07-03 (P3 — advisory, non-blocking).**
   `docs/implementation/KNOWN_FAILURES.md:27` still says the `test_e2e.py`
   route-count guard "was updated from 297 to 306" (RESOLVED in ETAPA 002).
   Historically accurate, but current readers may think 306 is the live value;
   the live value is 324. Consider adding "subsequently 315 (ETAPA 003) and 324
   (ETAPA 004)".

4. **D07-04 (P3 — cosmetic, non-blocking).**
   `tests/test_e2e.py:171–172` double-mentions the nine Git routes: line 171
   already sums "9 Git + 9 séries + 9 CTI = 324" and line 172 adds
   "+ 9 rotas aditivas /api/git/*". The assertion is correct; only the comment
   is redundant.

**Explicitly cleared (not defects):** `STAGE01_AUDIT.md` counts 181/360/148/0/43
are labelled as a "Fase A snapshot … see FEATURE_STATUS.json for the final
counts"; `README.md` contains no stale stage/count figures and already describes
the offline CTI bundle domain (line 38); the `types` citation is a real data
field, not a missing symbol.

## Commands

```
$ python3 - <<'PY'   # FEATURE_STATUS.json structural/count audit
  # 732 capabilities; 61 categories x 12; 81 backlog_ids each;
  # 59292 unique IDs contiguous 1..59292; counts 240/321/131/0/40 match
PY
$ python3 tools/check_references.py
  refs=1250 missing=0 out_of_range=0        (exit 0)

$ python3 -c "from garbage_intel.api import ROUTES; print(len(ROUTES))"
  324

$ python3 - <<'PY'   # AST audit of file+symbol CTI citations
  # 36 CTI rows; 18 cited files; 167 symbol citations;
  # 1 false positive ('types' return-dict key at taxii.py:347/353)
PY

$ python3 -m unittest discover -s tests -k "route_catalogue" \
    -k "string_paths_are_read_for_api_and_route_extraction" -v
  test_api_routes_improvements...test_route_catalogue_stays_at_324_routes ... ok
  test_e2e...test_route_catalogue_includes_all_107_w3_routes ... ok
  test_w3_24c...test_string_paths_are_read_for_api_and_route_extraction ... ok
  Ran 3 tests — OK

$ python3 -m unittest discover -s tests -p "test_cti_bundle_api.py" \
    -k "routes_are_additive_post_only_and_registered_once" -v
  test_cti_bundle_api...test_routes_are_additive_post_only_and_registered_once ... ok
  Ran 1 test — OK

$ head -6 .orchestra/dag.md        # total_tasks: 10, completed: 10, failed: 0
$ tail -5 .orchestra/history.md    # ends at [11:39] T007; no ETAPA 004 closure
$ head -7 docs/implementation/PROGRESS.md   # stale stage 003 / 207/348/134/0/43
```

## Recommendation

1. **Fix D07-01 before declaring ETAPA 004 closed:** rewrite
   `docs/implementation/PROGRESS.md` — `Current stage: 004 — CTI closed`,
   capabilities `240 existing / 321 partial / 131 planned / 0 rejected / 40
   needs_research`, `Stage 03: complete`, `Stage 04: complete`, and refresh the
   ledger rows 003/004 accordingly.
2. Append the ETAPA 004 closure entry to `.orchestra/history.md` (D07-02).
3. Optionally clean up D07-03/D07-04 advisory text; no functional impact.
4. No code, test or `FEATURE_STATUS.json` change is required — the 732-row
   inventory, the 33 CTI closures/citations, the DAG 10/10 state and all four
   324-route guards are correct and verified.
