---
id: "T011"
title: "Read-only series API wiring"
status: done
depends_on: "["T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009", "T010"]"
blocks: "[]"
token_budget: "80000"
priority: "high"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: done
---

## Objective
Expose additive read-only HTTP routes under /api/series/* gated on the analytics module.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/api.py", "tests/test_series_api.py"]
upstream_tasks: ["T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009", "T010"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] routes inventory, validate, classify, explain, export, report, integrity, index and watch accept only documented fields and reject unknown fields
- [ ] all routes read-only with no case/schema mutation; disabled analytics yields ModuleDisabledError; body caps respected
- [ ] _STATIC_FILES contains views-series.js; no migration and schema version remains 20
- [ ] python3 -m unittest tests.test_series_api -v passes

## Result
summary: P11 read-only series API, 20 tests passing
files_changed: garbage_intel/api.py, tests/test_series_api.py, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p11.md
