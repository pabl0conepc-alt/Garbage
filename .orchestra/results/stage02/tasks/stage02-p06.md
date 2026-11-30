---
id: "T006"
title: "Git validate and verify integrity"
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
Close the validar and verificar integridade verbs with object-level and ref-level verification.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_integrity.py", "tests/test_git_integrity.py", "docs/GIT_INTEGRITY.md"]
upstream_tasks: ["T002", "T003"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [x] validate_git reports per-record schema errors with stable reason codes and never raises on malformed data
- [x] verify_git_integrity recomputes object digests, checks declared hashes and reports first_mismatch without executing input
- [x] output states that this is tamper evidence, not a signature or external trust anchor
- [x] python3 -m unittest tests.test_git_integrity -v passes

## Result
summary: P06 implemented validate/verify_integrity verbs, 19 tests passing
files_changed: garbage_intel/git_integrity.py, tests/test_git_integrity.py, docs/GIT_INTEGRITY.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p06.md
