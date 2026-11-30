---
id: "T008"
title: "CTI UI wiring"
status: done
depends_on: "["T007"]"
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
Add one vanilla-JS screen driving the read-only CTI routes.

## Context Pointers
spec_sections: []
relevant_files: ["web/views-cti-bundle.js", "web/index.html", "web/app.js"]
upstream_tasks: ["T007"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] node --check web/views-cti-bundle.js passes and tests.test_ui_assets still passes
- [ ] nav hidden when module disabled; escaped output; no eval; one script tag and one G.NAV item

## Result
summary: P08 CTI bundle UI wiring, node-check and 11 UI asset tests passing
files_changed: web/views-cti-bundle.js, web/index.html, web/app.js, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage04-p08.md
