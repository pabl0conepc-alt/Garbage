# Stage 01 — agent 12 classification (slice 12/40)

Source slice: `.orchestra/input/clusters/stage01-slice-12.md` (19 distinct capabilities, ids 48601–50544).

Method: searched `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**` (especially
`W3_16A/B/C.md`, `W3_17A/B/C.md`, `W10_GAP_16A/B/C.md`, `REVERSE_EXPORT.md`,
`TESTING.md`), `garbage_intel/**` (`reverse_export.py`, `reverse_static.py`,
`deep_static.py`, `static_triage.py`, `malware_triage.py`, `modules/file_intel.py`,
`modules/correlation.py`, `monitoring.py`, `custody.py`, `evidence.py`, `db.py`,
`reporting.py`, `report_sections.py`, `api.py`), `tools/**`, `web/**` and `tests/**`.
The repo implements its own standard-library readers for the area-16/area-17
catalogue (`G-0751..G-0800`, `G-0801..G-0850`); Ghidra/radare2/LIEF appear only as
inspiration in the generated backlog dump and planning notes — no `.py` imports
them, so no capability is `needs_research` (no external tool or license is
required). All 19 capabilities operate on analyst-supplied files/bytes or local
laboratory data; none involves people/username search, profiling/correlation of
persons, unauthorized access, exploitation of third parties, stealth collection or
credential theft, so none is `rejected` on policy grounds.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Engenharia reversa — explicar funções e estruturas | 50059-50139 | partial | `garbage_intel/reverse_static.py:463` (`import_xrefs`), `:531` (`xrefs_for_function`), `:556` (`import_annotations`), `:3732` (`import_dwarf_symbols`); `docs/W3_16A.md:10-11`, `docs/W3_16B.md:30`; `tests/test_w3_16a.py:260,277`, `tests/test_w3_16b.py:490`; `web/views-w3-attack.js:231` ("Referências de uma função") | Descriptive primitives (xrefs, labels, DWARF subprograms with source lines) exist and are tested, but no operation combines them into a self-contained "explain this function/structure" output with stable reason codes. Not a duplicate of #13 (different object: functions vs executable formats). |
| 2 | Engenharia reversa — exportar funções e estruturas | 50140-50220 | existing | `garbage_intel/reverse_export.py:343` (`export_for_ghidra`, G-0751), `:457` (`import_ghidra_json`, G-0752), `:490` (`import_ghidra_csv`), `:535` (`map_functions_to_offsets`, G-0753); `garbage_intel/reverse_static.py:5972` (`build_analysis_project`, G-0799); `docs/REVERSE_EXPORT.md:7-16`; `tests/test_reverse_export.py:48,74,210`, `tests/test_w10_gap_16a.py:90,102`, `tests/test_w3_16c.py:537` | Working, tested offline Ghidra bridge: exports hashes/format/architecture/sections, imports analyst-supplied function lists, maps addresses to file offsets. Explicitly does not invent function names (`reverse_export.py:397`); ad-hoc output formats from the backlog (SARIF/STIX/CycloneDX) are not produced. |
| 3 | Engenharia reversa — gerar relatório funções e estruturas | 50221-50301 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON renderers); `garbage_intel/reverse_static.py:5972` (`build_analysis_project`); `garbage_intel/static_triage.py:4497` (`static_coverage_report`, G-0846); `docs/W3_16C.md:30`, `docs/W3_17C.md:39`; `web/views-w3-attack.js:233-238` (all area-16 function ops emit `json`/`text` only) | Generic case report renderers and a structured analysis project exist; no report builder consumes function-map/DWARF/xref analyses into the nine backlog output formats. |
| 4 | Engenharia reversa — indexar funções e estruturas | 50302-50382 | existing | `garbage_intel/reverse_static.py:1515` (`index_symbols`, G-0759), `:3829` (`index_strings`, G-0783), `:3732` (`import_dwarf_symbols`, G-0782); `docs/W3_16A.md:15`, `docs/W3_16B.md:30-31`; `tests/test_w3_16a.py:324,333`, `tests/test_w10_gap_16a.py:141`, `tests/test_w3_16b.py:490` | Tested indexing of exported/imported symbols, libraries and strings by section and offset with counts and bounded lists (`MAX_SYMBOLS`, `MAX_STRINGS`). |
| 5 | Engenharia reversa — inventariar funções e estruturas | 49573-49653 | partial | same implementations as #4: `garbage_intel/reverse_static.py:1515` (`index_symbols`), `:3732` (`import_dwarf_symbols`), `:3829` (`index_strings`); `docs/W3_16A.md:15`; `tests/test_w3_16a.py:324` | Inventory-shaped output (counts, exported/imported lists) exists, but no stable-key dedup, per-field provenance or source-file reference as required by the backlog variants. Not marked duplicate of #4: "indexar" produces a searchable index keyed by section/offset, "inventariar" requires provenance/dedup semantics that are absent. |
| 6 | Engenharia reversa — validar funções e estruturas | 49654-49734 | partial | `garbage_intel/reverse_static.py:2207` (`analyze_authenticode`, `structure_valid`); `garbage_intel/deep_static.py:1070` (`validate_wasm`, G-0790), `:2160` (`validate_corpus`, G-0800); `garbage_intel/static_triage.py:3051` (`header_size_consistency`, G-0828); `docs/W3_16C.md:21,31`, `docs/W3_17B.md:31`; `tests/test_w3_16c.py:356,562`, `tests/test_w3_17b.py:431` | Structural validators exist for binaries/corpus but no validator for the function/structure records themselves (e.g. schema validation of imported Ghidra function maps with per-record errors). |
| 7 | Engenharia reversa — verificar integridade funções e estruturas | 50464-50544 | partial | `garbage_intel/custody.py:29,34,74` (hash-chained custody, `README.md:21`); `garbage_intel/reverse_static.py:638` (`compare_function_maps`, G-0756), `:702` (`function_layout_changes`, G-0757); `docs/W3_16A.md:12-13`; `tests/test_w3_16a.py:294,303` | Generic evidence integrity plus before/after function-map deltas exist; no integrity check of function/structure data against a declared digest/baseline. Not a duplicate of #19 (different objects). |
| 8 | Executáveis — acompanhar ELF/PE/Mach-O | 49411-49491 | partial | `garbage_intel/monitoring.py:146` (`create_monitor`), `:262` (`run_monitor`), `README.md:32` (saved-query schedule + diffs); `garbage_intel/modules/file_intel.py:1822` (`list_file_analyses`) | Monitoring is for saved intel queries, not for watching an executable over time; stored file analyses provide history but no watcher/diff flow keyed by binary hash. |
| 9 | Executáveis — classificar ELF/PE/Mach-O | 48925-49005 | existing | `garbage_intel/modules/file_intel.py:1037` (`detect_format`, ELF/PE/Mach-O labels), `:1327` (`analyze_bytes`); `garbage_intel/static_triage.py:729` (`detect_magic_family`, G-0812); `garbage_intel/deep_static.py:550` (`_detect_format`), `:1940` (`architecture_report`, G-0797); `docs/W3_17A.md:21`, `docs/W3_16C.md:28`; `tests/test_w3_17a.py:302-303`, `tests/test_legacy_formats.py:187-189`, `tests/test_w3_16c.py:484` | Tested format/architecture classification: magic-byte family detection, declared-vs-observed architecture with unknown fields kept unresolved. Self-described as candidate identification, not intent (`static_triage.py:751`). |
| 10 | Executáveis — comparar ELF/PE/Mach-O | 48763-48843 | existing | `garbage_intel/reverse_static.py:638` (`compare_function_maps`), `:1592` (`compare_import_tables`), `:2170` (`compare_pe_imports`), `:2933` (`macho_fat_compare`, G-0776), `:3246` (`compare_debug_uuid`); `garbage_intel/deep_static.py:886` (`compare_toolchains`, G-0788), `:1940` (`architecture_report`); `docs/W3_16A.md:12,16`, `docs/W3_16B.md:17,24`; `tests/test_w3_16a.py:294`, `tests/test_w3_16b.py:445`, `tests/test_w3_16c.py:320` | Multiple tested comparison functions across ELF/PE/Mach-O; matching only by declared name/offset, differences reported as added/removed/missing rather than guessed. |
| 11 | Executáveis — correlacionar ELF/PE/Mach-O | 48844-48924 | partial | `garbage_intel/modules/file_intel.py:1888` (`similar_file_analyses`, TLSH/ssdeep/pHash ranking); `garbage_intel/malware_triage.py:616` (`fuzzy_distance_report`, G-0811); `garbage_intel/modules/correlation.py:20` (`correlate_indicators`); `docs/W3_17A.md:19-20`; `tests/test_fuzzy_hash.py:189`, `tests/test_geoint.py:75`, `tests/test_w3_17a.py:282` | File-level similarity/indicator correlation primitives exist and are tested (byte-level and visual only, `file_intel.py:1938`); no dedicated ELF/PE/Mach-O correlation flow with per-field provenance across the nine backlog output formats. Correlation is of files, not people — no policy issue. |
| 12 | Executáveis — detectar alterações ELF/PE/Mach-O | 49006-49086 | partial | `garbage_intel/reverse_static.py:702` (`function_layout_changes`), `:1247` (`elf_segment_anomalies`); `garbage_intel/deep_static.py:734` (`pe_overlays`), `:768` (`abnormal_padding`); `garbage_intel/static_triage.py:3051` (`header_size_consistency`), `:1209` (`analyze_timestamp_anomalies`); `docs/W3_16A.md:13`, `docs/W3_16C.md:17-18`, `docs/W3_17B.md:31`; `tests/test_w3_16a.py:303`, `tests/test_w3_16c.py:270,293`, `tests/test_w3_17b.py:431` | Change/anomaly primitives are tested, but no single flow takes two executable versions and reports cross-format changes. Overlaps #10 (comparar) on diff logic; anomaly detection (`abnormal_padding`, `header_size_consistency`) is additional, so #12 is not a duplicate of #10. |
| 13 | Executáveis — explicar ELF/PE/Mach-O | 49087-49167 | partial | `garbage_intel/modules/file_intel.py:1327` (`analyze_bytes`), `:667` (`_elf_structure`), `:805` (`_pe_structure`), `:913` (`_macho_structure`); `garbage_intel/deep_static.py:1940` (`architecture_report`); `garbage_intel/static_triage.py:4408` (`static_indicator_catalog`, G-0844, `meaning`/`signal`/`not`); `docs/W3_17C.md:37`; `api.py:499-500` (functions/binaries JSON routes) | Structured descriptions with notes and indicator meanings exist; no dedicated "explain this executable" operation producing a human-readable, reason-coded narrative. |
| 14 | Executáveis — exportar ELF/PE/Mach-O | 49168-49248 | partial | `garbage_intel/reverse_export.py:343` (`export_for_ghidra`); `garbage_intel/deep_static.py:2063` (`build_analysis_project`, G-0799 — offsets/hashes/references, optional UTF-8 JSON bytes); `garbage_intel/reporting.py:856` (`render_json_report`); `tools/evidence_export.py`; `docs/W3_16C.md:30`; `tests/test_reverse_export.py:48,74`, `tests/test_w3_16c.py:537` | Exportable metadata/project descriptions exist; no executable-analysis export flow in the backlog formats (JSON Lines, CSV, HTML, SQLite, SARIF, Markdown, STIX, CycloneDX). |
| 15 | Executáveis — gerar relatório ELF/PE/Mach-O | 49249-49329 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON); `garbage_intel/report_sections.py:46` (`methodology`); `garbage_intel/static_triage.py:4497` (`static_coverage_report`, G-0846); `docs/W3_17C.md:39`; no executable section selector found in `reporting.py`/`report_sections.py` | Generic case reports and a static-coverage report exist; no report builder consumes ELF/PE/Mach-O analyses into the requested formats. |
| 16 | Executáveis — indexar ELF/PE/Mach-O | 49330-49410 | partial | `garbage_intel/reverse_static.py:1515` (`index_symbols`), `:3829` (`index_strings`); `garbage_intel/db.py:1110-1113` (`search_index` FTS5 covers cases/entities/sources/evidence only, LIKE fallback); `garbage_intel/modules/file_intel.py:1672` (`_ensure_analysis_table`) | Binary content indexes (symbols/strings) exist; FTS5 does not index file/binary analyses, so no queryable index keyed by executable hash/format. |
| 17 | Executáveis — inventariar ELF/PE/Mach-O | 48601-48681 | partial | `garbage_intel/modules/file_intel.py:1822` (`list_file_analyses`), `:1888` (`similar_file_analyses`), `:1327` (`analyze_bytes`); `garbage_intel/api.py:1988-2024` (file analysis POST/GET); `garbage_intel/reverse_static.py:1515` (`index_symbols`) | Stored analysis inventory with format, hashes and timestamps exists; no stable-key dedup, per-field provenance and source-file reference across the nine backlog output formats. Not a duplicate of #16 (indexable search vs enumerated inventory). |
| 18 | Executáveis — validar ELF/PE/Mach-O | 48682-48762 | partial | `garbage_intel/deep_static.py:1070` (`validate_wasm`, G-0790), `:2160` (`validate_corpus`, G-0800 — declared vs observed format/architecture); `garbage_intel/static_triage.py:3051` (`header_size_consistency`, G-0828); `garbage_intel/reverse_static.py:2207` (`analyze_authenticode`, `structure_valid`); `docs/W3_16C.md:21,31`, `docs/W3_17B.md:31`; `tests/test_w3_16c.py:356,562`, `tests/test_w3_17b.py:431` | Structural/corpus validators exist; no general ELF/PE/Mach-O validator with a declared schema and per-record errors, and no cryptographic verification (explicitly out of scope, `docs/W3_16B.md:52`). |
| 19 | Executáveis — verificar integridade ELF/PE/Mach-O | 49492-49572 | partial | `garbage_intel/evidence.py:300` (`verify_evidence`, SHA-256 re-check); `garbage_intel/custody.py:29,34,74` (hash-chained custody); `garbage_intel/modules/file_intel.py:1718` (`analyze_file`, SHA-256/SHA-1/MD5); `garbage_intel/static_triage.py:4596` (`hash_reference`, G-0848); `garbage_intel/reverse_static.py:1668` (`pe_authenticode`, structure only); `README.md:21` | Generic evidence integrity and file hashing exist; no executable-specific integrity verdict (e.g. compare declared digest/structure hash against observed bytes), and signatures are explicitly never cryptographically verified. |

No duplicates: all 19 verbs+objects are distinct. The closest pairs were checked:
#4 vs #5 (index vs inventory), #10 vs #12 (compare vs change detection), #7 vs #19
(function data vs executable integrity), #13 vs #1 (executable vs function explanation)
and #16 vs #17 (index vs inventory). In each case the code paths or the required
semantics differ, so none is marked as a duplicate.

## Gaps

- **#1 Explicar funções/estruturas (partial)** — add an `explain_function` operation that
  joins DWARF subprograms, xrefs and annotations into one bounded, reason-coded narrative
  with provenance; currently only the individual readers exist.
- **#3 Gerar relatório funções/estruturas (partial)** — add a function/structure report
  builder over `compare_function_maps`, `import_dwarf_symbols` and `index_symbols` that
  emits the backlog formats; `reporting.py` only renders case reports.
- **#5 Inventariar funções/estruturas (partial)** — add deterministic stable keys, dedup,
  per-field provenance and a source-file reference to the symbol/function inventory.
- **#6 Validar funções/estruturas (partial)** — add a validator for imported
  function/structure records (schema, per-record errors), beyond binary/corpus validators.
- **#7 Verificar integridade funções/estruturas (partial)** — add an integrity baseline
  check for function-map/structure data (declared digest vs observed records), reusing
  `custody.entry_hash`; generic evidence custody is not function-level.
- **#8 Acompanhar executáveis (partial)** — add a watcher that records repeated analyses
  of the same binary by hash and diffs them; `monitoring.py` schedules intel queries only.
- **#11 Correlacionar executáveis (partial)** — expose a dedicated executable-to-executable
  correlation flow with per-field provenance; `similar_file_analyses` gives only byte/visual
  resemblance and explicitly denies shared authorship or purpose (`file_intel.py:1938`).
- **#12 Detectar alterações executáveis (partial)** — add a two-version executable diff
  that reports changes across ELF/PE/Mach-O formats, not only isolated anomaly primitives.
- **#13 Explicar executáveis (partial)** — promote `analyze_bytes` notes and
  `static_indicator_catalog` meanings into a standalone explain operation with stable codes.
- **#14 Exportar executáveis (partial)** — expose binary analyses in the nine backlog
  formats; `build_analysis_project` covers only the project/JSON shape.
- **#15 Gerar relatório executáveis (partial)** — add an executable section selector to
  `reporting.py`/`report_sections.py`; no builder consumes binary analyses today.
- **#16 Indexar executáveis (partial)** — index file/binary analyses (hash, format,
  architecture) in a queryable index; FTS5 `search_index` covers case records only.
- **#17 Inventariar executáveis (partial)** — add stable-key dedup, per-field provenance
  and source-file references to `list_file_analyses` output and expose the nine formats.
- **#18 Validar executáveis (partial)** — add a declared-schema structural validator with
  per-record errors for ELF/PE/Mach-O, beyond `validate_corpus` and `header_size_consistency`.
- **#19 Verificar integridade executáveis (partial)** — add an executable-specific
  integrity verdict comparing declared digests/structure hashes to observed bytes; generic
  `verify_evidence`/custody and `hash_reference` do not provide one.

Top 3 gaps: (1) no domain-specific export/report/index/inventory flows for functions and
executables in the backlog formats — only generic renderers, FTS5 and project JSON exist
(#3, #5, #14, #15, #16, #17); (2) no explain/validate/integrity operations at the
function/executable level — descriptive/structural primitives exist but are not assembled
into verdict-producing, provenance-carrying flows (#1, #6, #7, #13, #18, #19); (3) no
tracking or cross-executable correlation over time — monitoring covers saved intel queries
and similarity covering byte-level resemblance only (#8, #11, #12).

Status counts: `existing` 4 (#2, #4, #9, #10); `partial` 15 (#1, #3, #5, #6, #7, #8,
#11, #12, #13, #14, #15, #16, #17, #18, #19); `planned` 0; `rejected` 0;
`needs_research` 0.
