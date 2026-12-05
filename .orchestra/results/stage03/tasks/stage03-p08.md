---
id: "T008"
title: "Series export serializers"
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
Provide bounded, deterministic, escaped JSON/CSV/Markdown export of series data.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_export.py", "tests/test_series_export.py", "docs/SERIES_EXPORT.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] JSON round-trip preserves series_id and provenance; CSV quotes newlines/commas and prefixes formula-like cells
- [ ] Markdown escapes record content; exceeding the cap sets truncated=True
- [ ] functions return str/bytes only with no file or network write; unknown format raises ValidationError
- [ ] python3 -m unittest tests.test_series_export -v passes

## Result
summary: P08 series export serializers, 24 tests passing
files_changed: garbage_intel/series_export.py, tests/test_series_export.py, docs/SERIES_EXPORT.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p08.md
