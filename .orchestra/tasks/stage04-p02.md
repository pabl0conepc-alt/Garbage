---
id: "T002"
title: "CTI bundle readers"
status: running
depends_on: "["T001"]"
blocks: "[]"
token_budget: "80000"
priority: "high"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: pending
---

## Objective
Read STIX 2.1 bundles, MISP event exports and OpenCTI exports into the shared model.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_reader.py", "tests/test_cti_bundle_reader.py", "docs/CTI_BUNDLE_READER.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] read_stix_bundle, read_misp_export and read_opencti_export parse operator-supplied JSON with per-field provenance
- [ ] malformed objects become issues with reason codes; nesting and size are bounded
- [ ] no network, no PyMISP, no external tool invocation; python3 -m unittest tests.test_cti_bundle_reader -v passes

## Result
summary:
files_changed:
full_output:
