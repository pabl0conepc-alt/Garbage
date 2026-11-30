---
total_tasks: 11
completed: 7
failed: 0
running
---

## Tasks
| ID  | Title | Repo | Depends On | Status |
|-----|-------|------|------------|--------|
| T001 | Git shared model and bounds | Garbage | — | done |
| T002 | Git loose objects and pack reader | Garbage | T001 | done |
| T003 | Git refs and tag reader | Garbage | T001 | done |
| T004 | Git inventory, classify and index | Garbage | T002, T003 | done |
| T005 | Git compare, detect changes and correlate | Garbage | T002, T003 | done |
| T006 | Git validate and verify integrity | Garbage | T002, T003 | done |
| T007 | Git explain, export, report and track | Garbage | T004, T005, T006 | done |
| T008 | Read-only Git API wiring | Garbage | T004, T005, T006, T007 | pending |
| T009 | Git UI wiring | Garbage | T008 | pending |
| T010 | Git integration and negative matrix | Garbage | T004, T005, T006, T007, T008 | pending |
| T011 | Git docs and status bookkeeping | Garbage | T001, T002, T003, T004, T005, T006, T007, T008, T009, T010 | pending |

## Waves
- Wave 1: T001
- Wave 2: T002, T003
- Wave 3: T004, T005, T006
- Wave 4: T007
- Wave 5: T008
- Wave 6: T009, T010
- Wave 7: T011
