---
id: "T003"
title: "CTI inventory, classify and index"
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
Close inventariar, classificar and indexar over imported CTI objects.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_inventory.py", "tests/test_cti_bundle_inventory.py", "docs/CTI_BUNDLE_INVENTORY.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] inventory_cti produces a stable deduplicated catalogue with per-field provenance
- [ ] classify_cti assigns deterministic STIX/MISP/OpenCTI object types with reason codes
- [ ] index_cti builds a serializable queryable index; no SQL, no db.py import, no schema change
- [ ] python3 -m unittest tests.test_cti_bundle_inventory -v passes

## Result
summary: P03 CTI inventory/classify/index verbs, 43 tests passing
files_changed: garbage_intel/cti_bundle_inventory.py, tests/test_cti_bundle_inventory.py, docs/CTI_BUNDLE_INVENTORY.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p03.md
