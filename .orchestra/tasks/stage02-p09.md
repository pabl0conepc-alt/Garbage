---
id: "T009"
title: "Git UI wiring"
status: pending
depends_on: "["T008"]"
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
Add one vanilla-JS screen driving the read-only Git routes with additive nav integration.

## Context Pointers
spec_sections: []
relevant_files: ["web/views-git.js", "web/index.html", "web/app.js"]
upstream_tasks: ["T008"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] node --check web/views-git.js passes and tests.test_web_surface still passes
- [ ] nav entry hidden when the gating module is disabled; all rendered record content escaped
- [ ] no eval, no people or username fields, exactly one script tag and one additive G.NAV item

## Result
summary:
files_changed:
full_output:
