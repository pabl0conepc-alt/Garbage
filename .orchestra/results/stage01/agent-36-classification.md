# Stage 01 — agent 36 classification (slice 36/40)

Repository searched: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**` (notably
`docs/WINDOWS_ARTIFACTS.md`, `docs/ROADMAP.md`, `docs/SNIPER.md`,
`docs/ARCHITECTURE.md`, `docs/MODULE_DEVELOPMENT.md`, `docs/AUDITORIA_PLATAFORMA.md`,
`docs/API_REFERENCE.md`, `docs/implementation/BACKLOG_ANALYSIS.md`),
`garbage_intel/**`, `tools/**`, `web/**`, `tests/**`. All 19 capabilities were
checked for a real implementation; the two families below share one planned
module (video) and one set of EVTX readers respectively.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Vídeo — explicar frames e timestamps | 36451-36531 | planned | `DEVELOPMENT_STATUS.md:65` ("Expanded media forensics: OCR, video frames (module stays `planned`)"); `docs/MODULE_DEVELOPMENT.md:31`; `docs/ARCHITECTURE.md:99`; `docs/ROADMAP.md:19,88,232`; `docs/SNIPER.md:328`; no match after searching `garbage_intel/**`, `tools/**`, `tests/**` for `ffmpeg`/`mediainfo`/`video frame`/`frame extraction` (only `web/responsive.css:52` has a CSS `video` tag). | No code; would require optional FFmpeg/MediaInfo. Shares the single planned `media-forensics` module with #2–#7. |
| 2 | Vídeo — exportar frames e timestamps | 36532-36612 | planned | Same plan docs as #1 (`DEVELOPMENT_STATUS.md:65`, `docs/ROADMAP.md:232`); `docs/MEDIA_HASHES.md:1-9` lists only image hashes/EXIF helpers; no frame-export function found in `garbage_intel/modules/imaging.py` or `exif.py`. | Same planned module as #1; no duplicate (distinct operation). |
| 3 | Vídeo — gerar relatório frames e timestamps | 36613-36693 | planned | `garbage_intel/reporting.py:234,390,659,856` are generic renderers; no video/frame section in `garbage_intel/report_sections.py:34-220`; plan at `DEVELOPMENT_STATUS.md:65`, `docs/API_REFERENCE.md:817`. | Generic reporting exists but there is nothing video-specific to report; depends on #1–#7 planned module. |
| 4 | Vídeo — indexar frames e timestamps | 36694-36774 | planned | `garbage_intel/db.py:1110-1156` indexes cases/entities/sources/evidence only; no frame index found; `DEVELOPMENT_STATUS.md:65`. | Same planned module; generic FTS5 cannot be reused for frame data without a frame parser. |
| 5 | Vídeo — inventariar frames e timestamps | 35965-36045 | planned | `DEVELOPMENT_STATUS.md:65`; `docs/AUDITORIA_PLATAFORMA.md:35` ("Falta: ... frames de vídeo (dependeria do ffmpeg, opcional)"); no inventory function for media frames in `garbage_intel/**`. | Same planned module; image-only helpers in `garbage_intel/modules/imaging.py` do not cover video. |
| 6 | Vídeo — validar frames e timestamps | 36046-36126 | planned | `DEVELOPMENT_STATUS.md:65`; `docs/ROADMAP.md:88`; no `validate_video`/frame validator found after searching `garbage_intel/**`, `tests/**`. | Same planned module. |
| 7 | Vídeo — verificar integridade frames e timestamps | 36856-36936 | planned | `DEVELOPMENT_STATUS.md:65`; generic integrity helpers `garbage_intel/custody.py:74`, `garbage_intel/evidence.py:300`, `garbage_intel/forensic_acquisition.py:599` exist but no frame/stream integrity check; no match in `garbage_intel/**` for video integrity. | Same planned module; distinct from #6 (structural validation vs integrity). |
| 8 | Windows Event Logs — acompanhar arquivos EVTX | 25111-25191 | partial | `garbage_intel/windows_artifacts_advanced.py:1602` (`import_evtx_bookmarks`), `:1664` (`export_evtx_bookmarks`) track `source_file`/`channel`/`event_record_id` references; `garbage_intel/monitoring.py` schedules monitors generically; `tests/test_w3_03c.py:461-495`. | Bookmark tracking of positions exists; no EVTX file watcher/tailer and no Hayabusa/Chainsaw integration. "Nenhum registro EVTX é copiado ou lido" (`windows_artifacts_advanced.py:1657`). |
| 9 | Windows Event Logs — classificar arquivos EVTX | 24625-24705 | partial | `garbage_intel/windows_artifacts.py:223-258` (`channel_from_filename` → classic/operational/unknown); `garbage_intel/windows_forensics.py:325` (`categorise_defender_events`); `tests/test_windows_artifacts.py:175-195`; `docs/WINDOWS_ARTIFACTS.md:47-63`. | Classification is by filename only; BinXML payload (event_id/provider/message) is not expanded (`docs/WINDOWS_ARTIFACTS.md:20-30`), so event-level classification needs a trusted external export. |
| 10 | Windows Event Logs — comparar arquivos EVTX | 24463-24543 | partial | No EVTX-vs-EVTX comparator after searching `garbage_intel/windows_*.py`, `garbage_intel/compare.py:79` (generic `compare_runs`), `garbage_intel/windows_artifacts_advanced.py:442` (`diff_audit_policy`), `:1207` (`diff_appx_inventories`), `garbage_intel/windows_forensics.py:630,1635` (prefetch/hive comparisons). | Only generic diff helpers for other artifact types exist; no function accepts two EVTX files/record sets to compare. |
| 11 | Windows Event Logs — correlacionar arquivos EVTX | 24544-24624 | partial | `garbage_intel/windows_artifacts.py:302` (`correlate_boot_events`), `:384` (`iter_boot_events`); `tests/test_windows_artifacts.py:209,239`; `docs/WINDOWS_ARTIFACTS.md:65-100`. | Correlation of **events** (boot/shutdown/restart), not of people — allowed by policy. Partial because input requires `event_id` from a trusted full parser or synthetic/labelled data (`docs/WINDOWS_ARTIFACTS.md:28-30`); raw EVTX reader emits only record headers. |
| 12 | Windows Event Logs — detectar alterações arquivos EVTX | 24706-24786 | existing | `garbage_intel/windows_forensics.py:172` (`detect_record_gaps`, works on `event_record_id` available from raw EVTX), `:245` (`analyse_log_clearing`, IDs 104/1102); `garbage_intel/windows_artifacts_advanced.py:442` (`diff_audit_policy`); `tests/test_w3_03a.py:118,127,132`; `tests/test_w3_03a_gaps.py:167-168`. | Detection logic is implemented, tested and explicitly notes "a gap is not proof of log clearing". Log-clear detection needs `event_id` from an export; gaps alone work end to end. |
| 13 | Windows Event Logs — explicar arquivos EVTX | 24787-24867 | existing | `garbage_intel/windows_artifacts.py:98` (`parse_evtx_header`), `:188` (`extract_event_records`), `:261` (`analyse_evtx` combines header, inferred channel, records and `notes`); `docs/WINDOWS_ARTIFACTS.md:1-45`; `tests/test_windows_artifacts.py:60-156`. | Explains fixed structures and their limits; deliberately does not explain BinXML event content (`docs/WINDOWS_ARTIFACTS.md:20-30`). |
| 14 | Windows Event Logs — exportar arquivos EVTX | 24868-24948 | partial | `garbage_intel/windows_artifacts.py:188` (`extract_event_records` → dicts), `:261` (`analyse_evtx`); `garbage_intel/windows_artifacts_advanced.py:1664` (`export_evtx_bookmarks` → in-memory JSON); `tests/test_w3_03c.py:479,621`. | Exports record headers and bookmark references only; no BinXML payload export, no disk write (`windows_artifacts_advanced.py:1681`). |
| 15 | Windows Event Logs — gerar relatório arquivos EVTX | 24949-25029 | partial | Generic renderers `garbage_intel/reporting.py:234` (CSV), `:390` (HTML), `:659` (Markdown), `:856` (JSON); `garbage_intel/report_sections.py:34-220`; no `evtx` match in `reporting.py`, `report_sections.py` or `tools/evidence_export.py` after searching. | No EVTX-specific report section; analysis dicts could be embedded manually but no dedicated report exists. |
| 16 | Windows Event Logs — indexar arquivos EVTX | 25030-25110 | partial | `garbage_intel/db.py:1101-1156` (FTS5 over cases/entities/sources/evidence only); `garbage_intel/windows_artifacts_advanced.py:1515,1544` render inert XPath triage queries (`executed: False`, note at `:1588`); no EVTX indexer found. | Triage query rendering is not indexing; no searchable index of EVTX records. |
| 17 | Windows Event Logs — inventariar arquivos EVTX | 24301-24381 | existing | `garbage_intel/windows_artifacts_advanced.py:1359-1365` (`ARTIFACT_FAMILIES["event_logs"]` lists evtx channels), `:1466` (`build_completeness_profile`), `:1481` (`list_uncollected_sources`); `garbage_intel/api.py:542` (route); `tests/test_w3_03c.py:414,417,424`. | Inventory/coverage of declared EVTX sources with tests; catalogue-based (declared names), not derived by enumerating files on disk. |
| 18 | Windows Event Logs — validar arquivos EVTX | 24382-24462 | existing | `garbage_intel/windows_artifacts.py:59` (`EvtxFormatError`), `:98-127` (magic `ElfFile\0`, version, header sizes), `:130-216` (chunk magic, record signature/size checks); `docs/WINDOWS_ARTIFACTS.md:8-18,43-45`; `tests/test_windows_artifacts.py:78,104,111,118,133,141`. | Structural validation of fixed EVTX headers/chunks; BinXML payload is not validated (documented limit). |
| 19 | Windows Event Logs — verificar integridade arquivos EVTX | 25192-25272 | partial | Generic integrity: `garbage_intel/custody.py:29,74` (hash-chained event log), `garbage_intel/evidence.py:300` (`verify_evidence`), `garbage_intel/forensic_acquisition.py:599` (`verify_block_hashes`), `garbage_intel/preservation.py:199` (`verify_all`); no EVTX-specific integrity check after searching `garbage_intel/windows_*.py`. | EVTX file header has no checksum to verify; only generic evidence-level hash chains can cover an EVTX once ingested. |

No capability in this slice is a duplicate of another (the seven video rows are
distinct operations on one planned module). No row was `rejected`: none involves
search/enumeration/profiling/correlation of people, unauthorized access,
exploitation, stealth collection or credential theft — notably #11 correlates
boot/shutdown **events**, and the Windows advanced module explicitly drops
person-keyed fields (`garbage_intel/windows_artifacts_advanced.py:83`,
`tests/test_w3_03c.py:548,565`).

## Gaps

- **#1–#7 — Vídeo frames e timestamps (planned):** no module, function, route or
  test exists. Missing: a standard-library-safe or optional-engine frame/timestamp
  reader behind FFmpeg/MediaInfo, plus the seven operations (explain, export,
  report, index, inventory, validate, integrity). All seven are explicitly listed
  as `planned` in `DEVELOPMENT_STATUS.md:65`, `docs/ROADMAP.md:88,232`,
  `docs/MODULE_DEVELOPMENT.md:31`, `docs/ARCHITECTURE.md:99` and
  `docs/SNIPER.md:328`; the tools are named but not installed/called anywhere.
- **#8 — acompanhar EVTX (partial):** only bookmark references exist
  (`windows_artifacts_advanced.py:1602,1664`); missing file watching/tailing and
  any Hayabusa/Chainsaw live follow.
- **#9 — classificar EVTX (partial):** classification is by file name only
  (`windows_artifacts.py:223`); missing BinXML event/provider classification
  (explicitly out of scope at `docs/WINDOWS_ARTIFACTS.md:20-30`).
- **#10 — comparar EVTX (partial):** no EVTX-to-EVTX comparison at all; missing a
  function that takes two EVTX byte streams/record sets and reports differences
  (changes in record counts, IDs, channels, metadata).
- **#11 — correlacionar EVTX (partial):** `correlate_boot_events` works only on
  records carrying `event_id` from a trusted full parser or labelled input;
  missing the full-parser link so raw EVTX bytes can be correlated end to end.
- **#14 — exportar EVTX (partial):** missing BinXML payload export/rendered
  messages; current output is 24-byte record headers and bookmark references,
  and export is memory-only.
- **#15 — gerar relatório EVTX (partial):** missing an EVTX-specific report
  section/template; only generic CSV/HTML/Markdown/JSON renderers exist.
- **#16 — indexar EVTX (partial):** missing an EVTX record index/search;
  `build_evtx_triage_queries` produces inert XPath strings with
  `executed: False` (`windows_artifacts_advanced.py:1579,1588`).
- **#19 — verificar integridade EVTX (partial):** missing an EVTX-native
  integrity check; can only rely on generic evidence custody hashes after
  ingestion (`custody.py:74`, `evidence.py:300`).

Status counts: **4 existing** (#12, #13, #17, #18), **8 partial**
(#8, #9, #10, #11, #14, #15, #16, #19), **7 planned** (#1–#7),
**0 rejected**, **0 needs_research**, **0 duplicates**.
