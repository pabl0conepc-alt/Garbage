---
id: "T013"
title: "Series integration and negative matrix"
status: done
depends_on: "["T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009", "T010", "T011"]"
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
Prove the nine open capabilities compose offline and that all failure modes fail closed.

## Context Pointers
spec_sections: []
relevant_files: ["tests/test_series_integration.py"]
upstream_tasks: ["T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009", "T010", "T011"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] one end-to-end flow covers inventory, index round-trip, validate, seal/verify, classify, explain, export, report and watch
- [ ] negative cases cover tampered seal, malformed/oversized index, unknown API fields, oversized input, disabled module, provenance fusion attempt and a socket guard
- [ ] all files written only under tempfile.TemporaryDirectory; python3 -m unittest tests.test_series_integration -v passes

## Result
summary: P13 series integration and negative matrix, 10 tests passing
files_changed: tests/test_series_integration.py, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p13.md
