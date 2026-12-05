---
id: "T007"
title: "Read-only CTI API wiring"
status: done
depends_on: "["T003", "T004", "T005", "T006"]"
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
Expose additive read-only routes under /api/cti-bundle/* with unknown-field rejection.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/api.py", "tests/test_cti_bundle_api.py"]
upstream_tasks: ["T003", "T004", "T005", "T006"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] routes inventory, validate, compare, integrity, explain, export, report, index and track are read-only
- [ ] unknown fields rejected; disabled module yields ModuleDisabledError; schema version stays 20
- [ ] _STATIC_FILES contains views-cti-bundle.js; python3 -m unittest tests.test_cti_bundle_api -v passes

## Result
summary: P07 read-only CTI API, 13 tests passing
files_changed: garbage_intel/api.py, tests/test_cti_bundle_api.py, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p07.md
