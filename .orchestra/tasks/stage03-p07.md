---
id: "T007"
title: "Unified series explanation"
status: done
depends_on: "["T001", "T002", "T006"]"
blocks: "[]"
token_budget: "80000"
priority: "medium"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: done
---

## Objective
Compose annotation, timezone and anomaly primitives into one provenance-carrying explanation flow.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_explain.py", "tests/test_series_explain.py", "docs/SERIES_EXPLAIN.md"]
upstream_tasks: ["T001", "T002", "T006"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] output contains notes, reasons, evidence_refs, totals and every statement carries its source
- [ ] annotated events are copies (input unchanged via copy.deepcopy); no causal claim from mere proximity
- [ ] unknown annotation category rejected; deterministic; python3 -m unittest tests.test_series_explain -v passes

## Result
summary: P07 series explanation flow, 11 tests passing
files_changed: garbage_intel/series_explain.py, tests/test_series_explain.py, docs/SERIES_EXPLAIN.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p07.md
