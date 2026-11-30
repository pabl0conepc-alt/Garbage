---
id: "T010"
title: "Offline series watch"
status: done
depends_on: "["T001", "T002", "T003", "T005"]"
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
Implement manual baseline/change tracking for series with capped history and explicit-path state.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_watch.py", "tests/test_series_watch.py", "docs/SERIES_WATCH.md"]
upstream_tasks: ["T001", "T002", "T003", "T005"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] first run status=baseline, identical second run unchanged, changed run changed with added/removed series ids
- [ ] due_series_watches produces one catch-up after missed slots, never a burst; history capped at 50 and diff at 500
- [ ] state written atomically only to an explicit operator path; no import of net, no webhook, no background thread
- [ ] python3 -m unittest tests.test_series_watch -v passes

## Result
summary: P10 series offline watch, 34 tests passing
files_changed: garbage_intel/series_watch.py, tests/test_series_watch.py, docs/SERIES_WATCH.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p10.md
