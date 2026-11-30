---
total_tasks: "14"
completed: 0
failed: 0
status: pending
---

## Tasks
| ID  | Title | Repo | Depends On | Status |
|-----|-------|------|------------|--------|
| T001 | Series shared primitives | Garbage | — | pending |
| T002 | Series inventory and catalog | Garbage | T001 | pending |
| T003 | Persistent sidecar series index | Garbage | T001, T002 | pending |
| T004 | Series validation | Garbage | T001 | pending |
| T005 | Series integrity seal | Garbage | T001 | pending |
| T006 | Rule-based series classifier | Garbage | T001, T002 | pending |
| T007 | Unified series explanation | Garbage | T001, T002, T006 | pending |
| T008 | Series export serializers | Garbage | T001, T002 | pending |
| T009 | Series report generation | Garbage | T001, T002, T004, T006, T007, T008, T005 | pending |
| T010 | Offline series watch | Garbage | T001, T002, T003, T005 | pending |
| T011 | Read-only series API wiring | Garbage | T002, T003, T004, T005, T006, T007, T008, T009, T010 | pending |
| T012 | Series UI wiring | Garbage | T011 | pending |
| T013 | Series integration and negative matrix | Garbage | T002, T003, T004, T005, T006, T007, T008, T009, T010, T011 | pending |
| T014 | Series docs and status bookkeeping | Garbage | T001, T002, T003, T004, T005, T006, T007, T008, T009, T010, T011, T012, T013 | pending |

## Waves
- Wave 1: T001
- Wave 2: T002, T004, T005
- Wave 3: T003, T006, T008
- Wave 4: T007, T010
- Wave 5: T009
- Wave 6: T011
- Wave 7: T012, T013
- Wave 8: T014
