---
id: "T001"
title: "Git shared model and bounds"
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
Implement the shared GitSource model, deterministic canonicalisation, stable ids, bounds and Result contract that all other Git modules import.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_model.py", "tests/test_git_model.py", "docs/GIT_MODEL.md"]
upstream_tasks: []
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] coerce_source accepts a GitSource, a dict and a filesystem path; filesystem mode is read-only and never writes
- [ ] canonical and stable_id are stable across dict key orders; input is never mutated (assert with copy.deepcopy)
- [ ] oversized input raises GitLimitError; invalid argument types raise TypeError/ValueError
- [ ] at least 10 tests pass in python3 -m unittest tests.test_git_model -v

## Result
summary: P01 implemented git_model contract, 30 tests passing
files_changed: garbage_intel/git_model.py, tests/test_git_model.py, docs/GIT_MODEL.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p01.md
