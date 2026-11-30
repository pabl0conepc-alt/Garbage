---
id: "T005"
title: "Git compare, detect changes and correlate"
status: done
depends_on: "["T002", "T003"]"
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
Close the comparar, detectar alterações and correlacionar verbs across two Git sources or snapshots.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_compare.py", "tests/test_git_compare.py", "docs/GIT_COMPARE.md"]
upstream_tasks: ["T002", "T003"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] compare_git_sources reports added/removed/changed objects and refs with stable keys
- [ ] detect_git_changes returns before/after verdicts with reason codes and no guessed identities
- [ ] correlate_git_records links objects to refs and commits with per-field provenance, never people
- [ ] python3 -m unittest tests.test_git_compare -v passes

## Result
summary: P05 implemented compare/detect_changes/correlate verbs, 30 tests passing; cross-module check 191 tests OK
files_changed: garbage_intel/git_compare.py, tests/test_git_compare.py, docs/GIT_COMPARE.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p05.md
