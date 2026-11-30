---
id: "T007"
title: "Git explain, export, report and track"
status: done
depends_on: "["T004", "T005", "T006"]"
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
Close the explicar, exportar, gerar relatório and acompanhar verbs with offline, bounded outputs.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_reporting.py", "tests/test_git_reporting.py", "docs/GIT_REPORTING.md"]
upstream_tasks: ["T004", "T005", "T006"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [x] explain_git produces provenance-carrying statements with reason codes and no inferred causality
- [x] export_git supports JSON, JSON Lines, CSV, Markdown and HTML with escaping, formula-safe CSV and deterministic ordering
- [x] git_report_sections composes validated sections with a generated method statement; track_git compares supplied snapshots only (no scheduler, no webhook, no network)
- [x] python3 -m unittest tests.test_git_reporting -v passes

## Result
summary: P07 implemented explain/export/report/track verbs, 37 tests passing
files_changed: garbage_intel/git_reporting.py, tests/test_git_reporting.py, docs/GIT_REPORTING.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p07.md
