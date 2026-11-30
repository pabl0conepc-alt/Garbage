---
id: "T009"
title: "Series report generation"
status: done
depends_on: "["T001", "T002", "T004", "T006", "T007", "T008", "T005"]"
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
Build a series-specific section selector composing inventory, validation, classification, explanation, integrity and export.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_report.py", "tests/test_series_report.py", "docs/SERIES_REPORT.md"]
upstream_tasks: ["T001", "T002", "T004", "T006", "T007", "T008", "T005"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] default render includes all six sections plus a generated method statement; any known subset can be selected
- [ ] unknown section or format raises ValidationError; output deterministic and all record content escaped
- [ ] no data leaves the process; python3 -m unittest tests.test_series_report -v passes

## Result
summary: P09 series report composition, 29 tests passing
files_changed: garbage_intel/series_report.py, tests/test_series_report.py, docs/SERIES_REPORT.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p09.md
