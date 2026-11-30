---
total_tasks: 10
completed: 10
failed: 0

---

## Tasks
| ID  | Title | Repo | Depends On | Status |
|-----|-------|------|------------|--------|
| T001 | CTI bundle shared model | Garbage | — | done |
| T002 | CTI bundle readers | Garbage | T001 | done |
| T003 | CTI inventory, classify and index | Garbage | T001, T002 | done |
| T004 | CTI compare, detect changes and correlate | Garbage | T001, T002 | done |
| T005 | CTI validation and integrity | Garbage | T001, T002 | done |
| T006 | CTI explain, export, report and track | Garbage | T003, T004, T005 | done |
| T007 | Read-only CTI API wiring | Garbage | T003, T004, T005, T006 | done |
| T008 | CTI UI wiring | Garbage | T007 | done |
| T009 | CTI integration and negatives | Garbage | T003, T004, T005, T006, T007 | done |
| T010 | CTI docs and status bookkeeping | Garbage | T001, T002, T003, T004, T005, T006, T007, T008, T009 | done |

## Waves
- Wave 1: T001
- Wave 2: T002
- Wave 3: T003, T004, T005
- Wave 4: T006
- Wave 5: T007
- Wave 6: T008, T009
- Wave 7: T010
