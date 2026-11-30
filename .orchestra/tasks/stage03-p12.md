---
id: "T012"
title: "Series UI wiring"
status: done
depends_on: "["T011"]"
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
Add one vanilla-JS screen driving the read-only series routes, with additive nav integration.

## Context Pointers
spec_sections: []
relevant_files: ["web/views-series.js", "web/index.html", "web/app.js"]
upstream_tasks: ["T011"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] node --check web/views-series.js passes and tests.test_ui_assets still passes
- [ ] nav entry hidden when analytics disabled; all rendered record content escaped; no eval and no people/username fields
- [ ] exactly one script tag added to index.html and exactly one additive G.NAV item in app.js

## Result
summary: P12 series UI wiring, node-check and 11 UI asset tests passing
files_changed: web/views-series.js, web/index.html, web/app.js, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage03-p12.md
