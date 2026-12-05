---
id: "T004"
title: "Git inventory, classify and index"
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
Close the inventariar, classificar and indexar verbs over objects, refs and packs.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_inventory.py", "tests/test_git_inventory.py", "docs/GIT_INVENTORY.md"]
upstream_tasks: ["T002", "T003"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [x] inventory_git produces a stable, deduplicated catalog of objects, refs and packs with per-field provenance
- [x] classify_git assigns deterministic categories (commit/tree/blob/tag/pack/ref) with reason codes
- [x] index_git builds a serializable, queryable index; no SQL, no db.py import, no schema change
- [x] python3 -m unittest tests.test_git_inventory -v passes

## Result
summary: P04 implemented inventory/classify/index verbs, 21 tests passing
files_changed: garbage_intel/git_inventory.py, tests/test_git_inventory.py, docs/GIT_INVENTORY.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p04.md
