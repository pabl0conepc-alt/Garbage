---
id: "T006"
title: "Rule-based series classifier"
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
Close the planned classification capability with a deterministic stdlib rule-based classifier.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/series_classifier.py", "tests/test_series_classifier.py", "docs/SERIES_CLASSIFIER.md"]
upstream_tasks: ["T001", "T002"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] synthetic flat, spike, drop and gap fixtures classify as flat, spiky, falling and gappy; too few samples yields insufficient
- [ ] bucket_seconds<=0, window<=0 or threshold<=0 raise ValueError; every class carries reason codes and evidence counts
- [ ] deterministic, non-mutating; docs say lead for review not attribution and confirm no scikit-learn
- [ ] python3 -m unittest tests.test_series_classifier -v passes

## Result
summary: P06 rule-based series classifier, 28 tests passing
files_changed: garbage_intel/series_classifier.py, tests/test_series_classifier.py, docs/SERIES_CLASSIFIER.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p06.md
