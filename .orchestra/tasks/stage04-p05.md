---
id: "T005"
title: "CTI validation and integrity"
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
Close validar and verificar integridade for imported CTI bundles.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_integrity.py", "tests/test_cti_bundle_integrity.py", "docs/CTI_BUNDLE_INTEGRITY.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] validate_cti reports per-record schema errors with stable reason codes and never raises on malformed data
- [ ] verify_cti_integrity compares declared digests and reports first_mismatch; no signature claim
- [ ] python3 -m unittest tests.test_cti_bundle_integrity -v passes

## Result
summary: P05 CTI validation/integrity verbs, 30 tests passing
files_changed: garbage_intel/cti_bundle_integrity.py, tests/test_cti_bundle_integrity.py, docs/CTI_BUNDLE_INTEGRITY.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p05.md
