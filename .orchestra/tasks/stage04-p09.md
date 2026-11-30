---
id: "T009"
title: "CTI integration and negatives"
status: running
depends_on: "["T003", "T004", "T005", "T006", "T007"]"
blocks: "[]"
token_budget: "80000"
priority: "high"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: pending
---

## Objective
Prove the CTI capabilities compose offline and fail closed.

## Context Pointers
spec_sections: []
relevant_files: ["tests/test_cti_bundle_integration.py"]
upstream_tasks: ["T003", "T004", "T005", "T006", "T007"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] one flow covers inventory, index, compare, validate, verify, classify, explain, export, report and track
- [ ] negatives cover malformed bundle, cyclic relationship, oversized source, unknown API fields and socket guard
- [ ] all writes under tempfile.TemporaryDirectory; python3 -m unittest tests.test_cti_bundle_integration -v passes

## Result
summary:
files_changed:
full_output:
