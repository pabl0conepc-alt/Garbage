---
id: "T002"
title: "Git loose objects and pack reader"
status: done
depends_on: "["T001"]"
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
Read loose objects and pack index v2 entries from an analyst-supplied .git source with hash verification and bounded delta resolution.

## Context Pointers
spec_sections: []
relevant_files: ["garbage_intel/git_objects.py", "tests/test_git_objects.py", "docs/GIT_OBJECTS.md"]
upstream_tasks: ["T001"]
context_repos: []
context_files: ["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]

## Acceptance Criteria
- [ ] read_loose_object decodes zlib, parses type/size header and verifies SHA-256/SHA-1 digest against the object id
- [ ] read_pack_index parses v2 fanout and sorted SHA table; read_pack_entry resolves OFS_DELTA and REF_DELTA chains with a depth bound
- [ ] malformed or truncated objects produce issues with reason codes, never exceptions; oversized input raises GitLimitError
- [ ] python3 -m unittest tests.test_git_objects -v passes with hand-crafted fixture bytes only

## Result
summary: P02 implemented Git loose object/pack index/delta reader, 37 tests passing
files_changed: garbage_intel/git_objects.py, tests/test_git_objects.py, docs/GIT_OBJECTS.md, docs/implementation/MASTER_ROADMAP.md
full_output: .orchestra/results/stage02-p02.md
