---
id: "T005"
title: "Series integrity seal"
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
Implement series-level tamper evidence with SHA-256 and a per-record hash chain.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_integrity.py", "tests/test_series_integrity.py", "docs/SERIES_INTEGRITY.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] reordering, editing or deleting one record sets valid=False and reports the correct first_mismatch_index
- [ ] identical events with different dict key order produce the same head; declared-digest mismatch is an issue not an exception
- [ ] output notes state this is not a digital signature or trusted timestamp; input not mutated
- [ ] python3 -m unittest tests.test_series_integrity -v passes

## Result
summary: P05 series integrity hash chain, 24 tests passing
files_changed: garbage_intel/series_integrity.py, tests/test_series_integrity.py, docs/SERIES_INTEGRITY.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p05.md
