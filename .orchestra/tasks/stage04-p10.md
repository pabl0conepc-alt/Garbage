---
id: "T010"
title: "CTI docs and status bookkeeping"
status: running
depends_on: "["T001", "T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009"]"
blocks: "[]"
token_budget: "80000"
priority: "medium"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: pending
---

## Objective
Make closure of the CTI domains auditable.

## Context Pointers
spec_sections: []
relevant_files: ["docs/CTI_BUNDLES.md", "README.md", "docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]
upstream_tasks: ["T001", "T002", "T003", "T004", "T005", "T006", "T007", "T008", "T009"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] all STIX/TAXII, MISP and OpenCTI open rows become existing with real function/test evidence
- [ ] status counts become existing 240 / partial 321 / planned 131 / needs_research 40 with total 732 unchanged; README gets one row and one doc bullet; roadmap headers for STIX/TAXII, MISP and OpenCTI show 0 open capabilities; the 3 already-existing CTI rows keep their original citations
- [ ] json.tool and git diff --check clean

## Result
summary:
files_changed:
full_output:
