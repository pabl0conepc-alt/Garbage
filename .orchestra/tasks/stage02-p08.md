---
id: "T008"
title: "Read-only Git API wiring"
status: running
depends_on: "["T004", "T005", "T006", "T007"]"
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
Expose additive read-only HTTP routes under /api/git/* with unknown-field rejection and no schema change.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/api.py", "tests/test_git_api.py"]
upstream_tasks: ["T004", "T005", "T006", "T007"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] routes inventory, validate, compare, integrity, explain, export, report, index and track are read-only and reject unknown fields
- [ ] disabled module yields the existing ModuleDisabledError path; existing body caps respected
- [ ] _STATIC_FILES contains views-git.js; schema version remains 20 and no migration is added
- [ ] python3 -m unittest tests.test_git_api -v passes

## Result
summary:
files_changed:
full_output:
