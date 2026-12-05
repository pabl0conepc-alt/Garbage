# Stage 01 — audit agent 21 classification (slice 21/40)

Slice: `.orchestra/input/clusters/stage01-slice-21.md` — 19 distinct capabilities (1539 backlog proposals).
Repository searched: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**` (including
`docs/implementation/BACKLOG_CLUSTERS.json` and `docs/implementation/BACKLOG_ANALYSIS.md`),
`garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, plus `.orchestra/input/**` to
locate the backlog metadata. Offline, local files only; no source files modified.

Each verdict applies to all 81 surface variants of the capability (9 contexts ×
9 output formats), per `docs/implementation/BACKLOG_ANALYSIS.md:1-13`.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | MISP — indexar eventos e taxonomias | 44470-44550 | needs_research | No local MISP event/taxonomy index found after searching `garbage_intel/**/*.py`, `tools/**`, `web/**`, `tests/**`; only remote attribute lookup at `garbage_intel/cti_platforms.py:431-470`, export builder at `garbage_intel/cti_export.py:500`, and "not delivered" note for MISP-event bulk import at `docs/ROADMAP.md:70-72`. `PyMISP` occurs only in `.orchestra/input/clusters/stage01-slice-21.md:4` and `docs/implementation/BACKLOG_CLUSTERS.json:46863`; "taxonomia" only in `docs/PLANO_OSINT_CSINT.md:54`. | No PyMISP adapter or taxonomy model is vendored; external tool availability/licence cannot be verified offline. Remote lookup by IOC value is not a local index. |
| 2 | MISP — inventariar eventos e taxonomias | 43741-43821 | needs_research | Same negative search as #1. Adjacent code is push history (`garbage_intel/cti_platforms.py:338-342`) and server version check (`:304-316`), neither an inventory; documented integration is case→MISP plus IOC lookup (`README.md:44`, `docs/CTI_PLATFORMS_IMPROVEMENTS.md:1-6`). | Not a duplicate of #1: inventory (listing events/taxonomies) and index (searchable index) are distinct verbs, but both need the same missing MISP data model. PyMISP availability unknown. |
| 3 | MISP — validar eventos e taxonomias | 43822-43902 | partial | `garbage_intel/cti_platforms.py:82-97` `_validate_misp_event` checks `Event` wrapper, uuid, `Attribute` list and per-attribute type/value before a push; called at `:345-358`; tested at `tests/test_cti_platforms_improvements.py:76-93`. | Real, tested event validation exists, but only for events generated from a local case; no validation of arbitrary/imported MISP events and no taxonomy validation at all (`docs/PLANO_OSINT_CSINT.md:54` is the only taxonomy mention). |
| 4 | MISP — verificar integridade eventos e taxonomias | 44632-44712 | needs_research | No integrity check for MISP events or taxonomies after searching the same paths; `garbage_intel/cti_platforms.py:304-316` only reports server version, and generic integrity tooling is scoped elsewhere (`garbage_intel/evidence.py:300`, `garbage_intel/forensic_acquisition.py:599`). | No hash/signature verification of MISP objects; PyMISP not vendored, availability unknown. Not people/credential profiling — safe in scope if implemented against the analyst's own server. |
| 5 | Memória — acompanhar dumps de memória | 29971-30051 | needs_research | No Volatility 3 code found after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`; "Volatility 3" occurs only in `.orchestra/input/clusters/stage01-slice-21.md:8-19` and `docs/implementation/BACKLOG_CLUSTERS.json:47355-48708`. Adjacent code: volatile acquisition checklist (`garbage_intel/ir_dossier.py:702`, `docs/W3_20A.md:19-20`) and generic saved-query monitors (`garbage_intel/monitoring.py:146,262`). | A checklist is planning, not dump tracking; no Volatility 3 adapter exists offline. |
| 6 | Memória — classificar dumps de memória | 29485-29565 | partial | `garbage_intel/unix_artifacts_ext.py:81` `CRASH_DUMP_MAGICS`, `:1153` `classify_core_dump`, `:1233` `inspect_core_dumps` classify caller-supplied core dumps by ELF `ET_CORE`/magic/name without executing or loading them; `tests/test_w3_04b.py:253-256`; `docs/W3_04B.md:45`. | Only Unix core dumps are classified (magic/name); no Volatility 3 profiles, Windows/macOS RAM image classification, or plugin output classification. Paging-file presence metadata at `garbage_intel/windows_artifacts_advanced.py:765` is metadata only. |
| 7 | Memória — comparar dumps de memória | 29323-29403 | needs_research | No dump-to-dump comparison after searching the same paths; `garbage_intel/acquisition_ops.py:822` `compare_image_blocks` and `garbage_intel/acquisition_workflow.py:1314` `compare_inspections` compare disk-image blocks/inspections, not memory dumps. | Adjacent disk-image comparison is not equivalent; Volatility 3 not available offline. |
| 8 | Memória — correlacionar dumps de memória | 29404-29484 | needs_research | No dump correlation found after searching the same paths; generic event correlation lives in `garbage_intel/temporal_hunt.py` and `garbage_intel/hunt_timeline.py`, not applied to dumps. | Correlation here is between analyst-supplied dumps, not people profiling, so it is not rejected by policy; it is unimplemented and Volatility 3 is unavailable. |
| 9 | Memória — detectar alterações dumps de memória | 29566-29646 | needs_research | No dump change detection found after searching the same paths; the only dump-specific diff-like helper is the generic `compare_inspections` for acquisitions (`garbage_intel/acquisition_workflow.py:1314`). | Would require a Volatility 3-backed dump state/model; none exists. |
| 10 | Memória — explicar dumps de memória | 29647-29727 | needs_research | No memory-dump explainer found after searching the same paths; `garbage_intel/unix_artifacts_ext.py:1169` `build_crash_debug_plan` only describes a future external-debugger step (`docs/W3_04B.md:44`) and never interprets dump contents. | A debugger plan is not an explanation of memory artefacts; Volatility 3 plugin output interpretation absent. |
| 11 | Memória — exportar dumps de memória | 29728-29808 | partial | Dump metadata can be serialized via `garbage_intel/unix_artifacts_ext.py:218-246` `ArtifactReport.to_dict()` (used by `inspect_core_dumps`, `:1233`); arbitrary files, including dump files, can be stored and exported as case evidence (`garbage_intel/evidence.py:100,350`; `tools/evidence_export.py:263`). | Only metadata/whole-file evidence export exists; no Volatility 3 derived artefacts (process list, injections, etc.) and no dump-specific JSON Lines/CSV/SARIF export. |
| 12 | Memória — gerar relatório dumps de memória | 29809-29889 | partial | `inspect_core_dumps` and `parse_coredumpctl_info` (`garbage_intel/unix_artifacts_ext.py:1233,1271`) build `ArtifactReport` objects with `items`, `summary`, `notes` and `to_dict()` (`:218-246`); covered by `tests/test_w3_04b.py:256-270`. | This is a metadata inventory report for core dumps, not a Volatility 3 memory-analysis report; no renderer for the backlog's output formats. |
| 13 | Memória — indexar dumps de memória | 29890-29970 | needs_research | No dump index after searching the same paths; `garbage_intel/hunt_notebook.py` indexes hunt queries/datasets and the FTS5 search in `garbage_intel/db.py` indexes workspace records, neither memory dumps. | No Volatility 3 output model to index; external tool unavailable. |
| 14 | Memória — inventariar dumps de memória | 29161-29241 | partial | `garbage_intel/unix_artifacts_ext.py:1233` `inspect_core_dumps` inventories dump name, classification, size, SHA-256 with `executed=False`; `:1271` `parse_coredumpctl_info` inventories dump metadata; `garbage_intel/windows_artifacts_advanced.py:765` `inspect_paging_files` records hiberfil/pagefile presence; `docs/W3_03C.md:42`; `tests/test_w3_04b.py:256-262`. | Inventory is limited to caller-supplied core-dump/paging metadata; no Volatility 3 image inventory. |
| 15 | Memória — validar dumps de memória | 29242-29322 | partial | `garbage_intel/unix_artifacts_ext.py:1153` `classify_core_dump` validates magic/ELF type/name convention and returns `unknown` otherwise; `:1233` rejects unsupported entries and bounds `max_dumps`; `tests/test_w3_04b.py:253-255`. | Structural validation of core dumps only; no RAM image format validation (e.g. Windows crash dump headers) and no Volatility 3 profile/symbol validation. |
| 16 | Memória — verificar integridade dumps de memória | 30052-30132 | partial | `inspect_core_dumps` computes SHA-256 over provided dump bytes (`garbage_intel/unix_artifacts_ext.py:1233-1268`); generic integrity helpers exist at `garbage_intel/evidence.py:300` and `garbage_intel/forensic_acquisition.py:599`. | Hashing exists, but no integrity verification of a Volatility 3 dump format, no detached signature/chain check tied to dumps and no comparison against a manifest. |
| 17 | Metadados de rede — acompanhar logs de protocolos | 39691-39771 | partial | Zeek TSV ingestion at `garbage_intel/capture_review.py:631-731` (`_detect_zeek_type`, `import_zeek_logs`), temporal helpers `:944` `capture_gaps`, `:984` `timestamp_report`, and `:1590` `protocol_coverage`; wired at `garbage_intel/api.py:571` and `web/views-w3-infra.js:120`; tested at `tests/test_w3_11c.py:200-242`; documented at `docs/W3_11C.md:31-40`. | No continuous tracker for newly imported Zeek logs; `garbage_intel/monitoring.py:146,262` monitors saved connector searches only. All functions are offline, caller-supplied input only. |
| 18 | Metadados de rede — classificar logs de protocolos | 39205-39285 | partial | `garbage_intel/capture_review.py:631` `_detect_zeek_type` classifies Zeek log types from `#fields`; `garbage_intel/net_protocol_forensics.py:1330` `classify_flows` groups flows by protocol/confidence; `garbage_intel/detection_lifecycle.py:3178` `map_sensor_fields` maps Zeek/Suricata fields to the internal schema; `docs/W3_18B.md:31`, `tests/test_w3_11c.py:219-230`. | Zeek log-type detection and packet-flow classification exist, but no classifier of Zeek log records by protocol taxonomy with confidence over the imported logs. Zeek is parsed natively, so no external tool research is needed. |
| 19 | Metadados de rede — comparar logs de protocolos | 39043-39123 | partial | `garbage_intel/capture_review.py:908` `compare_captures` diffs TCP/UDP flows between two captures (`only_a`/`only_b`/`common`, with documented limitations); `:828` `correlate_eve` groups EVE log events by `flow_id`; `docs/W3_11C.md:36,38`. | Comparison is over packet captures, not Zeek TSV logs; there is no Zeek-log-to-Zeek-log diff. Native code exists, so not `needs_research`. |

No two capabilities in this slice are behaviorally identical: the 19 titles are
unique verb + subject combinations. "indexar" vs "inventariar" (MISP #1/#2,
memory #13/#14) and "comparar" vs "detectar alterações" (memory #7/#9) are
related but distinct operations, so no duplicate marks were applied.

No capability was rejected: none requests search/enumeration/profiling/correlation
of people, unauthorized access, exploitation of third parties, stealth collection
or credential theft. The MISP paths target the analyst's own configured server
with masked keys and private addresses only when explicitly allowed
(`garbage_intel/cti_platforms.py:3-13,178-186`); memory and Zeek processing is
offline and operates only on caller-supplied data (`docs/W3_11C.md:5-20`,
`garbage_intel/unix_artifacts_ext.py:1233-1268`).

Status counts: `existing` 0, `partial` 10, `planned` 0, `rejected` 0,
`needs_research` 9.

## Gaps

### MISP (tool reference: PyMISP)
Only case→MISP event push, IOC value lookup, server version check and an
outbound-event payload validator exist (`garbage_intel/cti_platforms.py`,
`garbage_intel/cti_export.py`, `README.md:44`). Bulk MISP-event import is
explicitly not delivered (`docs/ROADMAP.md:70-72`). No PyMISP adapter or
taxonomy model is vendored, so availability/licence must be researched offline.

- **#1 indexar** — a local MISP event/taxonomy index and PyMISP-backed ingestion;
  today only remote `restSearch` lookups by IOC value.
- **#2 inventariar** — an event/taxonomy inventory; push history and `getVersion`
  are not inventories.
- **#4 verificar integridade** — hash/signature verification for MISP events and
  taxonomies; no such check exists.
- **#3 validar (partial)** — extend `_validate_misp_event` to arbitrary imported
  events and add taxonomy validation.

### Memória (tool reference: Volatility 3)
No Volatility 3 integration, plugin runner, symbol/profile handling or RAM image
parser exists anywhere in the repo. The only dump-aware code is metadata-only
core-dump/paging handling (`garbage_intel/unix_artifacts_ext.py:1153-1332`,
`garbage_intel/windows_artifacts_advanced.py:765-815`) and a volatile acquisition
checklist (`garbage_intel/ir_dossier.py:702`). Volatility 3 availability/licence
must be researched; if unavailable, all remaining work must stay offline against
analyst-supplied dumps.

- **#5 acompanhar**, **#13 indexar** — no dump tracker or dump index.
- **#7 comparar**, **#9 detectar alterações** — no dump-to-dump diff or change
  detection; existing `compare_image_blocks` is disk-image only.
- **#8 correlacionar** — no dump correlation engine (of dumps, not people).
- **#10 explicar** — no interpretation of dump contents; `build_crash_debug_plan`
  only schedules an external debugger.
- **#6 classificar (partial)** — extend to RAM images and Volatility profiles.
- **#11 exportar (partial)** — export Volatility-derived artefacts and the
  backlog's JSON Lines/CSV/SARIF variants, not just `ArtifactReport.to_dict()`.
- **#12 gerar relatório (partial)** — a real memory-analysis report renderer.
- **#14 inventariar (partial)** — inventory memory images beyond core dumps.
- **#15 validar (partial)** — validate RAM image formats, not only core magic.
- **#16 verificar integridade (partial)** — bind dump hashes to a manifest or
  signature, not just compute SHA-256.

### Metadados de rede (tool reference: Zeek)
Zeek logs are parsed natively as TSV (`garbage_intel/capture_review.py:631-731`),
so no external tool research is needed. All three capabilities have adjacent
code but none is complete for Zeek logs.

- **#17 acompanhar** — no continuous tracking of imported Zeek log batches or
  state over time; only one-shot import and packet timestamp reports.
- **#18 classificar** — no classifier over imported Zeek records by protocol
  taxonomy/confidence (only `#fields` type detection and packet-flow classes).
- **#19 comparar** — `compare_captures` diffs packet captures; a Zeek-log-to-Zeek-log
  comparison (records/typed fields) is missing.
