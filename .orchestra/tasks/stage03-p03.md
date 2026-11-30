---
id: "T003"
title: "Persistent sidecar series index"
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
Build a deterministic serializable series index with explicit operator-supplied path persistence and no database change.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_index.py", "tests/test_series_index.py", "docs/SERIES_INDEX.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] build_series_index round-trips byte-identically under json.dumps(sort_keys=True)
- [ ] query_series_index returns at most limit entries sorted by series_id and honours signature/provenance/time filters
- [ ] read_index rejects files over 10 MiB or malformed content with ValidationError; write_index uses temp+replace and refuses paths outside the caller directory
- [ ] no import of db.py, no SQL, no schema change; python3 -m unittest tests.test_series_index -v passes

## Result
summary: P03 series sidecar index, 24 tests passing
files_changed: garbage_intel/series_index.py, tests/test_series_index.py, docs/SERIES_INDEX.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p03.md
