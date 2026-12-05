# Backlog progress

Two idea catalogues feed the backlog. Both were written as proposals, not as
claims about the code, so each item is audited before it is called done.

## GARBAGE_1200_IDEIAS_NOVAS.md (G-0001 to G-1200)

All 1,200 IDs were implemented in wave 3 (60 modules, indexed in
[W3_INDEX.md](../W3_INDEX.md)) and then audited one by one in the 60
`docs/W10_GAP_*.md` files: implementation, documentation, test, offline and
non-goal columns for every ID. Each module has its own `tests/test_w3_*.py`
suite; 33 blocks also carry a `tests/test_w10_gap_*.py` regression guard.

## GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md

The 59,292 lines are combinations: 61 areas x 12 verbs (inventory, classify,
index, compare, detect changes, correlate, validate, verify integrity,
explain, export, report, track) x 81 variants of scope, property and output
format. They collapse to **732 capabilities**, recorded one per entry in
[FEATURE_STATUS.json](FEATURE_STATUS.json) with status, evidence, notes and
the backlog line ranges each capability covers.

Statuses: `existing` (evidence cites live code and tests), `partial`
(related code exists, a named gap remains), `planned` (nothing yet),
`rejected`, `needs_research` (scope or safety question open, for example
endpoint response actions or active API testing).

`tools/check_feature_status.py` re-reads every file and symbol cited by an
`existing` entry; `tests/test_check_feature_status.py` runs it in CI, so a
rename or deletion that breaks a claim fails the suite.

Current counts (2026-12-01): 288 existing / 298 partial / 106 planned /
0 rejected / 40 needs_research.

## Stage ledger

| Stage | Domain | Capabilities | Status |
|---|---|---|---|
| 001 | Audit of all 732 capabilities | 732 | done |
| 002 | Git e histórico, Integridade Git | 24 | done (PR #66) |
| 003 | Anomalias (temporal series) | 12 | done (PR #66) |
| 004 | STIX/TAXII, MISP, OpenCTI | 36 | done (PR #66) |
| 005 | Inventário de serviços (Nmap XML) | 12 | done (PR #66); reviewed in stage 006 |
| 006 | Inventário endpoint (osquery/Fleet exports) | 12 | done ([ENDPOINT_INVENTORY.md](../ENDPOINT_INVENTORY.md)) |
| 007 | Auditoria de banco (catalog exports) | 12 | done ([DB_AUDIT.md](../DB_AUDIT.md)) |
| 008 | Firmware (image scan) | 12 | done ([FIRMWARE.md](../FIRMWARE.md)) |
| 009+ | Carving, DAST, OCR, Áudio, Vídeo, ... | | planned |

## Review notes

Stage 006 opened with a review of the stage 005 Nmap module, which had been
merged without an independent reviewer. Defects found and fixed are listed in
[NMAP_SERVICES.md](../NMAP_SERVICES.md#review-2026-12-01).
