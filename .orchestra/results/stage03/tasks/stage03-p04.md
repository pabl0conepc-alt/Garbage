---
id: "T004"
title: "Series validation"
status: done
depends_on: "["T001"]"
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
Provide per-record schema validation with stable, documented reason codes.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_validation.py", "tests/test_series_validation.py", "docs/SERIES_VALIDATION.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] invalid timestamp, missing required field, unknown field and duplicate id map to documented reason codes
- [ ] series_schema_report aggregates counts deterministically; malformed records never raise; bad argument types raise TypeError/ValueError
- [ ] more than 20000 events truncated with a counter; timezone declarations cross-checked via review_timezone_divergence
- [ ] python3 -m unittest tests.test_series_validation -v passes

## Result
summary: P04 series validation, 24 tests passing
files_changed: garbage_intel/series_validation.py, tests/test_series_validation.py, docs/SERIES_VALIDATION.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p04.md
