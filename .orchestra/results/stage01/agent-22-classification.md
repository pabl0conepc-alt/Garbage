# Stage 01 — audit slice 22 classification (agent 22)

Source slice: `.orchestra/input/clusters/stage01-slice-22.md` (19 capabilities, 1539 proposals).

Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
for the two domains. The generated backlog dump
(`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md` and
`docs/implementation/BACKLOG_CLUSTERS.json`) was used only to confirm ID ranges and restate
the plan, never as implementation evidence. For network metadata the real implementation is
`garbage_intel/capture_review.py` (W3-11C, G-0535–G-0550) plus
`garbage_intel/net_protocol_forensics.py` (W3-18B), both tested and exposed through
`garbage_intel/api.py:571` and `web/views-w3-infra.js:120`. For media, the only real code is a
bounded pure-Python EXIF reader (`garbage_intel/modules/exif.py:221 parse_exif`) consumed by
file analysis, the GEOINT map and the file view; there is **no** ExifTool/MediaInfo adapter
(no call/import in any `.py`) and no media XMP/IPTC extraction — PDF XMP handling in
`garbage_intel/document_containers.py:1580` is a different format. The registry marks
`media-forensics` as `planned`/`0.0.0` (`garbage_intel/db.py:416-419`) and the roadmap lists
"Expanded media forensics (OCR, XMP/IPTC and video frames)" as not delivered
(`docs/ROADMAP.md:88-89`). Both reference tools are inspiration ("inspirado nas capacidades
documentadas"), not dependencies, so no capability is `needs_research`. All flows consume
analyst-supplied/local files or offline captures; "correlacionar" here joins protocol records,
flows or EXIF GPS to case points — never people — and all sources are explicitly
authorized, so none is `rejected` on policy grounds. No two capabilities in this slice are
the same behavior (compare/diff, correlate/join, integrity/hash and inventory/list remain
distinct verbs), so there are no duplicates.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Metadados de rede — inventariar logs de protocolos | 38881-38961 | existing | `garbage_intel/capture_review.py:642` (`import_zeek_logs`), `:1590` (`protocol_coverage`); `tests/test_w3_11c.py:210,218,495`; `docs/W3_11C.md:31,41` (G-0538, G-0548); `garbage_intel/api.py:571` | Tested offline import of Zeek `conn/dns/http/ssl/files` TSV into typed records with `source` provenance, plus protocol coverage counts by IP version. Nine proposal output variants are not all wired (native dict/API JSON; CSV/JSON/Parquet only for flows via `export_flow_metadata`). |
| 2 | Metadados de rede — validar logs de protocolos | 38962-39042 | partial | `garbage_intel/capture_review.py:645-655` (`max_records`/`log_type` validation), `:686-688` (unknown fields skipped, `skipped` counter), `:1061` (`_validate_criteria`); `tests/test_w3_11c.py:230,370,394` | Argument/criteria validation and field filtering work, but there is no schema validator that emits per-record errors with provenance for Zeek logs. |
| 3 | Metadados de rede — correlacionar logs de protocolos | 39124-39204 | existing | `garbage_intel/capture_review.py:828` (`correlate_eve`); `tests/test_w3_11c.py:267,276,286`; `docs/W3_11C.md:33` (G-0540); `garbage_intel/net_protocol_forensics.py:1357,1402` (`endpoint_pivot`, `conversation_matrix`); `garbage_intel/api.py:571` | EVE records correlated by `flow_id` preserving each individual event and unassociated events; flow-level pivot/conversation correlation also exists. Network events/flows only — no people correlation. |
| 4 | Metadados de rede — detectar alterações logs de protocolos | 39286-39366 | existing | `garbage_intel/capture_review.py:908` (`compare_captures`), `:944` (`capture_gaps`), `:984` (`timestamp_report`); `tests/test_w3_11c.py:292,311,320,331`; `docs/W3_11C.md:34-36` (G-0541–G-0543) | Before/after flow diff (`only_a`/`only_b`/`common`), inter-interface gaps and out-of-order/timestamp jumps are tested and deterministic. |
| 5 | Metadados de rede — explicar logs de protocolos | 39367-39447 | partial | `garbage_intel/capture_review.py:617,721,821,924,977` (`limitations`/explanation fields), `:442-451` (semantic labels); `garbage_intel/report_sections.py:46` (methodology statement); `tests/test_w3_11c.py:180-189` | Outputs carry bounded explanatory `limitations` and semantic labels, but there is no standalone "explain these protocol logs" operation with stable reason codes. |
| 6 | Metadados de rede — exportar logs de protocolos | 39448-39528 | partial | `garbage_intel/capture_review.py:1501` (`export_flow_metadata`), `:1479` (`_export_destination`); `tests/test_w3_11c.py:406,412,421,428,445`; `garbage_intel/reporting.py:234,856` | CSV/JSON/minimal Parquet export exists for normalized flows with a local-path guard; imported Zeek log records are returned only as a dict and `export_flow_metadata` is not in the API/UI operation list (`api.py:571`, `web/views-w3-infra.js:120`). |
| 7 | Metadados de rede — gerar relatório logs de protocolos | 39529-39609 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON renderers); `garbage_intel/report_sections.py:46`; `garbage_intel/capture_review.py:984,1590` (report-ready summaries) | Generic case-oriented renderers plus protocol/timestamp summaries exist; no report section selector dedicated to protocol logs or to the nine proposal formats. |
| 8 | Metadados de rede — indexar logs de protocolos | 39610-39690 | partial | `garbage_intel/db.py:1091-1098` (`SEARCH_SOURCES` FTS5 over cases/entities/evidence/file analyses), `:1101` (`fts5_available`); `garbage_intel/capture_review.py:642` (in-memory-only result) | Generic FTS5/LIKE global search exists but no index of protocol-log records; `capture_review` never persists to the database. |
| 9 | Metadados de rede — verificar integridade logs de protocolos | 39772-39852 | existing | `garbage_intel/capture_review.py:1534` (`provenance_hashes`); `tests/test_w3_11c.py:475,478,487`; `docs/W3_11C.md:40` (G-0547); `garbage_intel/custody.py` (generic chain) | SHA-256/SHA-512 and sizes of the original capture and each derived log are recorded and tested; no verifier that re-checks a stored log against a saved digest. |
| 10 | Mídia — acompanhar EXIF/XMP/IPTC | 34831-34911 | planned | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for an EXIF/XMP/IPTC watcher (`monitoring.py:146,262` monitors saved queries only); `garbage_intel/db.py:416-419`; `docs/ROADMAP.md:88-89` | Backlog only. No media-metadata tracking flow and no XMP/IPTC reader for images. |
| 11 | Mídia — classificar EXIF/XMP/IPTC | 34345-34425 | partial | `garbage_intel/modules/file_intel.py:1436-1444` (`exif-gps` finding), `:41` (import); `garbage_intel/static_triage.py:4399` (meaning/signal/not); `garbage_intel/modules/exif.py:221` | One EXIF GPS lead is classified as "provenance lead, not origin proof"; no taxonomy/classifier over EXIF/XMP/IPTC fields and no XMP/IPTC extraction. |
| 12 | Mídia — comparar EXIF/XMP/IPTC | 34183-34263 | partial | `garbage_intel/document_containers.py:1580` (`pdf_metadata_compare`), `:1653-1657` (`exact_match`/`normalized_match`/`mismatches`); `docs/W3_08A.md:32`; `garbage_intel/compare.py:1-8` (different domain) | Real metadata comparison exists only as PDF XMP-vs-Info; no comparison of image/video EXIF, XMP or IPTC between files. Not a duplicate of #14: compare = diff of two records, detect changes = before/after over time. |
| 13 | Mídia — correlacionar EXIF/XMP/IPTC | 34264-34344 | partial | `garbage_intel/geoint.py:88-112` and `:136-154` (EXIF GPS → evidence/analysis map points with precision, camera and source); `garbage_intel/modules/exif.py:188` (`_gps`) | EXIF GPS is correlated to case points; no general EXIF/XMP/IPTC cross-record correlation engine. Correlation is of file metadata to locations, not of people. |
| 14 | Mídia — detectar alterações EXIF/XMP/IPTC | 34426-34506 | partial | `garbage_intel/document_containers.py:1653-1665` (XMP/Info mismatch flags), `:1580`; `garbage_intel/static_triage.py:1210` (timestamp anomaly detection); `docs/PLANO_OSINT_CSINT.md:109` (edit detection listed as future) | Metadata-inconsistency detection is PDF-XMP-only; no media EXIF edit/change detection, and metadata-based edit detection is explicitly planned rather than delivered. |
| 15 | Mídia — explicar EXIF/XMP/IPTC | 34507-34587 | partial | `web/views-file.js:399-418` (labeled EXIF panel with GPS validity), `garbage_intel/modules/exif.py:11-14` (GPS caveats), `garbage_intel/static_triage.py:4399` | Display and explanation primitives exist but no standalone explain operation or stable reason codes for EXIF/XMP/IPTC. |
| 16 | Mídia — exportar EXIF/XMP/IPTC | 34588-34668 | partial | `docs/API_REFERENCE.md:240-246` (`metadata.exif` served by analysis API), `garbage_intel/reporting.py:856` (JSON report), `tools/evidence_export.py:263` (`export_case_evidence`) | EXIF rides along inside analysis JSON and evidence exports; no dedicated export of EXIF/XMP/IPTC records in the nine proposal formats, and no XMP/IPTC fields. |
| 17 | Mídia — gerar relatório EXIF/XMP/IPTC | 34669-34749 | partial | `web/views-file.js:399-418` (EXIF report card), `garbage_intel/reporting.py:390,659` (HTML/Markdown renderers), `garbage_intel/report_sections.py:46` | EXIF appears in the file-analysis view; the case report engine has no EXIF/XMP/IPTC section selector. |
| 18 | Mídia — indexar EXIF/XMP/IPTC | 34750-34830 | partial | `garbage_intel/db.py:773-782` (`file_analyses.analysis_json` stores EXIF), `:1091-1098` (FTS indexes `format`, `sha256`, `media_type` only), `:1101-1104` | Analysis metadata is persisted but EXIF/XMP/IPTC fields are not indexed or searchable; no metadata index key or stable dedup. |
| 19 | Mídia — inventariar EXIF/XMP/IPTC | 34021-34101 | partial | `garbage_intel/modules/exif.py:221` (`parse_exif`), `garbage_intel/modules/file_intel.py:1436-1444`, `docs/API_REFERENCE.md:240-246`; `docs/ROADMAP.md:88-89` | Per-file EXIF extraction exists with bounded/sanitized values; no cross-file inventory with per-field provenance, stable dedup key or XMP/IPTC coverage. |

## Gaps

**Status counts:** existing 4 (#1, #3, #4, #9), partial 14 (#2, #5, #6, #7, #8, #11–#19),
planned 1 (#10), needs_research 0, rejected 0, duplicates 0. The network domain is largely
delivered by the W3-11C offline module; the media domain has only basic EXIF extraction.

Top gaps:

1. **No media XMP/IPTC support and no ExifTool/MediaInfo adapter** — affects all ten media
   capabilities. The only parser is `garbage_intel/modules/exif.py:221` (EXIF only); no `.py`
   calls ExifTool or MediaInfo; PDF XMP at `document_containers.py:1580` is not media. The
   registry says `media-forensics` is `planned`/`0.0.0` (`db.py:416-419`) and the roadmap lists
   XMP/IPTC as not delivered (`docs/ROADMAP.md:88-89`); the improvement is only sketched in
   `docs/PLANO_OSINT_CSINT.md:109`.
2. **No media-metadata verb flows** — #10 (acompanhar) has no watcher at all; #11–#19 have only
   single-file EXIF parsing, a GPS map correlation, a display card and generic report/export/
   FTS infrastructure. Missing: cross-file inventory with provenance/dedup, EXIF/XMP/IPTC
   schema validation with per-record errors, before/after change detection, a dedicated explain
   layer, and metadata-specific index/report/export selectors.
3. **Network output-variant and persistence gaps** — although the core verbs are tested, none
   of the nine proposal formats (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown,
   CycloneDX, STIX 2.1) is wired end-to-end to protocol-log results: `export_flow_metadata`
   covers only CSV/JSON/Parquet for flows and is absent from `api.py:571`; no per-record schema
   validator (#2), protocol-log report section (#7) or protocol-log index (#8) exists.

Per-capability gaps not already covered above:

- **#2 Validar** — add a Zeek-log schema validator returning per-record error codes and source
  line references, beyond `max_records`/`log_type` checks and skipped-field counting.
- **#5 Explicar** — aggregate the scattered `limitations` fields into a single explain result
  with stable reason codes for protocol logs.
- **#6 Exportar** — expose Zeek log records (not only flows) as CSV/JSON/JSON Lines and add the
  operation to the API/UI allowlist; keep the existing local-path guard.
- **#7 Gerar relatório** — add a protocol-log section to `reporting.py` that renders
  `protocol_coverage`/`timestamp_report`/`compare_captures` results in HTML/Markdown/etc.
- **#8 Indexar** — define a bounded index key for protocol-log records; FTS5 currently indexes
  file analyses by `format`/`sha256`/`media_type` only (`db.py:1091-1098`).
- **#11 Classificar** — generalize the single `exif-gps` lead into an EXIF/XMP/IPTC taxonomy;
  **#12 Comparar** — extend PDF-only XMP comparison to media files; **#13 Correlacionar** —
  add cross-record metadata correlation beyond GEOINT points; **#14 Detectar alterações** —
  add media metadata edit detection (planned at `PLANO_OSINT_CSINT.md:109`);
  **#15 Explicar** — add stable reason codes; **#16 Exportar** and **#17 Gerar relatório** —
  add dedicated metadata artifacts/sections; **#18 Indexar** — index EXIF/XMP/IPTC fields;
  **#19 Inventariar** — add per-field provenance and deterministic dedup across files.

## Applied corrections

- Metadados de rede — detectar alterações logs de protocolos → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
