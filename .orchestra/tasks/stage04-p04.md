---
id: "T004"
title: "CTI compare, detect changes and correlate"
status: done
depends_on: "["T001", "T002"]"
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
Close comparar, detectar alterações and correlacionar between CTI bundles/collections.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_compare.py", "tests/test_cti_bundle_compare.py", "docs/CTI_BUNDLE_COMPARE.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] compare_cti_bundles reports added/removed/changed objects by stable id
- [ ] detect_cti_changes returns before/after verdicts with reason codes and no guessed identities
- [ ] correlate_cti_records links STIX relationships, MISP events and OpenCTI entities with provenance, never people
- [ ] python3 -m unittest tests.test_cti_bundle_compare -v passes

## Result
summary: P04 CTI compare/detect/correlate verbs, 34 tests passing
files_changed: garbage_intel/cti_bundle_compare.py, tests/test_cti_bundle_compare.py, docs/CTI_BUNDLE_COMPARE.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p04.md
