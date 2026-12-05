---
id: "T004"
title: "Stage 01 audit slice 04 (19 capabilities)"
status: done
depends_on: "[]"
blocks: "[]"
token_budget: "80000"
priority: "high"
autonomy: "full_auto"
target_repo: ""
retry_count: "0"
evidence: false
verification_status: pending
---

## Objective
Classify the 19 distinct capabilities in .orchestra/input/clusters/stage01-slice-04.md against the current GARBAGE repository, producing an evidence-backed status and gap list.

## Context Pointers
spec_sections: []
relevant_files: [".orchestra/input/clusters/stage01-slice-04.md"]
upstream_tasks: []
context_repos: []
context_files: ["docs/implementation/BACKLOG_ANALYSIS.md", "README.md"]

## Acceptance Criteria
- [ ] All 19 assigned capabilities receive exactly one status from: existing, partial, planned, rejected, needs_research.
- [ ] Each classification cites concrete evidence: repo file path with line/section, or a documented search that found no implementation.
- [ ] Equivalent capabilities within the slice are marked as duplicates with a representative capability named.
- [ ] The full result table is written to .orchestra/results/stage01/agent-04-classification.md.
- [ ] No capability is marked implemented solely because a module name looks similar; actual behavior was inspected.

## Result
summary: 19 capabilities: 4 existing, 10 partial, 5 planned; carving family lacks extraction, integrity verdicts missing
files_changed: .orchestra/results/stage01/agent-04-classification.md
full_output: .orchestra/results/stage01/agent-04-classification.md
