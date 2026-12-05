---
id: "T002"
title: "Series inventory and catalog"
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
Group imported events into stable, deduplicated series with provenance kept separate.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_catalog.py", "tests/test_series_catalog.py", "docs/SERIES_CATALOG.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] two logically identical series in different input orders yield identical series_id and catalog JSON
- [ ] undated events counted but never fused; provenance systems kept in separate entries
- [ ] duplicate native ids and duplicate raw contents both reported; result has totals, issues, notes, valid
- [ ] no people fields are read; python3 -m unittest tests.test_series_catalog -v passes

## Result
summary: P02 series catalog, 17 tests passing
files_changed: garbage_intel/series_catalog.py, tests/test_series_catalog.py, docs/SERIES_CATALOG.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p02.md
