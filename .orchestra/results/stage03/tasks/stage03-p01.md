---
id: "T001"
title: "Series shared primitives"
status: done
depends_on: "[]"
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
Implement the pure, stdlib-only primitives (coerce_events, timestamp normalisation, stable SHA-256 series keys, bounds) that every other series module imports.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_common.py", "tests/test_series_common.py", "docs/SERIES_COMMON.md"]
upstream_tasks: []
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] coerce_events gives identical canonical records for list, {'events': ...}, JSON string and bytes
- [ ] input is never mutated (assert with copy.deepcopy) and canonical SHA-256 is stable across dict key orders
- [ ] malformed entries counted in totals.skipped; non bytes/text types raise TypeError; oversized input truncated=True at 20000 events
- [ ] at least 12 tests pass in python3 -m unittest tests.test_series_common -v

## Result
summary: P01 series_common primitives, 28 tests passing
files_changed: garbage_intel/series_common.py, tests/test_series_common.py, docs/SERIES_COMMON.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p01.md
