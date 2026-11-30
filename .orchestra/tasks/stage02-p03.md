---
id: "T003"
title: "Git refs and tag reader"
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
Read HEAD, loose refs, packed-refs and annotated tags into a deterministic ref inventory.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_refs.py", "tests/test_git_refs.py", "docs/GIT_REFS.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] read_refs resolves HEAD, refs/heads, refs/tags, refs/remotes and packed-refs with provenance for each ref
- [ ] annotated tag objects are dereferenced read-only; symbolic refs are resolved with a cycle bound
- [ ] duplicate or dangling refs are recorded as issues; input not mutated; deterministic ordering
- [ ] python3 -m unittest tests.test_git_refs -v passes

## Result
summary: P03 implemented Git refs/HEAD/packed-refs reader, 19 tests passing
files_changed: garbage_intel/git_refs.py, tests/test_git_refs.py, docs/GIT_REFS.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p03.md
