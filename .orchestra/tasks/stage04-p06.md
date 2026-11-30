---
id: "T006"
title: "CTI explain, export, report and track"
status: done
depends_on: "["T003", "T004", "T005"]"
blocks: "[]"
token_budget: "80000"
priority: "medium"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: true
verification_status: done
---

## Objective
Close explicar, exportar, gerar relatório and acompanhar for CTI bundles.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/cti_bundle_reporting.py", "tests/test_cti_bundle_reporting.py", "docs/CTI_BUNDLE_REPORTING.md"]
upstream_tasks: ["T003", "T004", "T005"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] explain_cti produces provenance statements with reason codes and no inferred causality
- [ ] export_cti supports JSON, JSON Lines, CSV, Markdown and STIX with escaping and deterministic ordering
- [ ] cti_report_sections composes validated sections; track_cti compares supplied snapshots only, no scheduler/network
- [ ] python3 -m unittest tests.test_cti_bundle_reporting -v passes

## Result
summary: P06 CTI reporting verbs, 61 tests passing
files_changed: garbage_intel/cti_bundle_reporting.py, tests/test_cti_bundle_reporting.py, docs/CTI_BUNDLE_REPORTING.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p06.md
