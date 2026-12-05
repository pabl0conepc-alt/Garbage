---
id: "T001"
title: "CTI bundle shared model"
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
Implement the shared CTI bundle model, canonicalisation, bounds and Result contract.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_model.py", "tests/test_cti_bundle_model.py", "docs/CTI_BUNDLE_MODEL.md"]
upstream_tasks: []
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] coerce_bundle accepts a CtiBundle, dict, JSON text/bytes and a read-only filesystem path
- [ ] canonical and stable_id stable across key orders; input never mutated; oversized input raises CtiLimitError
- [ ] invalid types raise TypeError/ValueError; no people/username fields in output
- [ ] python3 -m unittest tests.test_cti_bundle_model -v passes with at least 10 tests

## Result
summary: P01 CTI bundle shared model, 33 tests passing
files_changed: garbage_intel/cti_bundle_model.py, tests/test_cti_bundle_model.py, docs/CTI_BUNDLE_MODEL.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p01.md
