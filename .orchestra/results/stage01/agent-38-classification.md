# Stage 01 — audit slice 38 classification (agent 38)

Source slice: `.orchestra/input/clusters/stage01-slice-38.md` (19 capabilities, 1539 proposals).

Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
for a real implementation of each verb on each artifact pair. The generated backlog dump
(`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`) and
`docs/implementation/BACKLOG_CLUSTERS.json` were used only to locate the proposals, not as
implementation evidence. The three reference tools are inspiration only: GARBAGE ships its own
stdlib YARA subset (`garbage_intel/modules/yara_engine.py`) instead of YARA-X, and its own offline
macOS readers instead of mac_apt; no Python file imports or invokes FFmpeg/ffprobe/spectrogram code
(no match for `ffmpeg|ffprobe|spectrogram|waveform|MFCC` in any `.py`/`.js` outside the backlog/planning
docs). All flows operate on operator-supplied local files (rule sources, exported logs/plists, media
bytes); correlation here is between system artifacts, not people. No capability in this slice involves
search/enumeration/profiling of people, unauthorized access, exploitation of third parties, stealth
collection or credential theft, so none is `rejected` on policy grounds. `macos_forensics_extra.py`
and `macos_inventory.py` explicitly redact home-directory components, e-mails and credential-like
keys (`docs/W3_05A.md`, `docs/W3_05B.md`).

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | YARA — gerar relatório regras e correspondências | 48277-48357 | partial | `garbage_intel/report_sections.py:20-21` (SECTIONS has no YARA); `garbage_intel/reporting.py:189,239`; `garbage_intel/modules/file_intel.py:1734-1751` (YARA findings attached to a file analysis); `garbage_intel/static_triage.py:4497` (`static_coverage_report`); proposal `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:48316` | YARA matches are produced and embedded in analyses, but no report section/selector emits a dedicated rules-and-matches report in the proposal formats. |
| 2 | YARA — indexar regras e correspondências | 48358-48438 | partial | `garbage_intel/db.py:1091-1098` (SEARCH_SOURCES: `file_analyses` indexed by name/format/sha256/media_type only); `garbage_intel/workspace.py:1030,1682`; `garbage_intel/modules/yara_rules.py:88` (rulesets stored, not FTS-indexed); proposal `...FUNCIONALIDADES.md:48397` | Generic FTS5 global search exists; no index keyed by YARA rule name/tag/source hash or match. |
| 3 | YARA — inventariar regras e correspondências | 47629-47709 | existing | `garbage_intel/static_triage.py:4056,4081-4125` (`yara_rule_metadata`, G-0838: source_sha256 + per-rule name/tags/version/canonical sha256/string_count + scan summary); `garbage_intel/modules/yara_rules.py:88,94` (`list_rulesets`, `get_ruleset`); `tests/test_w3_17c.py:152,161`; `tests/test_w10_gap_17c.py:167`; `docs/W3_17C.md:31`; `docs/W10_GAP_17C.md:54` | Tested, deterministic, provenance-preserving inventory of rule sets; per-match listing is summary-level (`match_count`, `timed_out`, `engine`) rather than one record per match. |
| 4 | YARA — validar regras e correspondências | 47710-47790 | existing | `garbage_intel/modules/yara_rules.py:47,58,210` (`validate_source`, `check_source`, `test_source`); `garbage_intel/static_triage.py:4182` (`validate_yara_for_bulk`, G-0840); `docs/YARA_ENGINE_IMPROVEMENTS.md:11-46` (line/rule/hint errors, limits); `tests/test_yara.py:34,71,122`; `tests/test_yara_engine_improvements.py` | Tested compile/validation with actionable errors; validation against a benign corpus is also covered. |
| 5 | YARA — verificar integridade regras e correspondências | 48520-48600 | partial | `garbage_intel/static_triage.py:4081-4125` (records `source_sha256` and canonical per-rule sha256 but performs no verification against a known-good digest); `garbage_intel/evidence.py:300` (`verify_evidence`, generic evidence hash check); `README.md:21` (hash-chained custody); proposal `...FUNCIONALIDADES.md:48559` | Hashes are recorded, not verified; no YARA-specific integrity verdict. |
| 6 | macOS forensics — acompanhar Unified Logs e plist | 28999-29079 | partial | `garbage_intel/monitoring.py:146,262` (`create_monitor`, `run_monitor` — saved queries only); `garbage_intel/macos_artifacts.py:299,438,487` (offline one-shot parsers); proposal `...FUNCIONALIDADES.md:29038` | No watcher/scheduled comparison over exported Unified Logs or plists; monitoring is for saved connector queries. |
| 7 | macOS forensics — classificar Unified Logs e plist | 28513-28593 | partial | `garbage_intel/macos_artifacts.py:381,399` (`group_by_subsystem`, `summarize_subsystems`); `tests/test_macos_artifacts.py:129`; `garbage_intel/macos_inventory.py:515,2064` (`classify_metadata_name`, `classify_findings`, G-0248); `garbage_intel/api.py:553` (parse op `classify`) | Domain classification primitives exist (subsystem buckets, metadata-name labels, evidence-vs-absence findings), but no single classifier covering both Unified Logs and plist. |
| 8 | macOS forensics — comparar Unified Logs e plist | 28351-28431 | partial | `garbage_intel/api.py:551` (macOS compare ops: fsevents, launch_items, tcc, tm_snapshots, firmware, filevault, file_sharing, code_signatures — no logs/plist); `garbage_intel/macos_forensics_extra.py:1046,1416,1738`; `garbage_intel/macos_inventory.py:391,1106,1505,1895`; proposal `...FUNCIONALIDADES.md:28390` | Tested, API-exposed macOS comparisons exist but for adjacent artifacts; no before/after diff of Unified Logs or plist metadata. |
| 9 | macOS forensics — correlacionar Unified Logs e plist | 28432-28512 | partial | `garbage_intel/macos_forensics_extra.py:467` (`correlate_fsevents`, G-0204, FSEvents↔APFS inventory); `docs/W3_05A.md:36`; proposal `...FUNCIONALIDADES.md:28471` | Correlation glue exists for FSEvents, not between Unified Logs and plist; correlation is of system artifacts, not people, so no policy issue. |
| 10 | macOS forensics — detectar alterações Unified Logs e plist | 28594-28674 | partial | `garbage_intel/macos_artifacts.py:717` (`directory_changes`, FSEvents only); `tests/test_macos_artifacts.py:275`; `garbage_intel/macos_forensics_extra.py:1046` (compare_launch_items), `:1416` (compare_tm_snapshots); proposal `...FUNCIONALIDADES.md:28633` | Change/diff detection exists for FSEvents and adjacent artifacts; no before/after change summary for Unified Logs or plist. |
| 11 | macOS forensics — explicar Unified Logs e plist | 28675-28755 | partial | `garbage_intel/macos_artifacts.py:219-223,238` (warnings/notes on skipped records); `garbage_intel/macos_inventory.py:2064` (`classify_findings`: evidence-backed conclusions vs absence-based hypotheses); `docs/W3_05B.md:57`; proposal `...FUNCIONALIDADES.md:28714` | Parsers emit explanatory notes and reason labels; no standalone "explain this log/plist" operation with stable reason codes. |
| 12 | macOS forensics — exportar Unified Logs e plist | 28756-28836 | partial | `garbage_intel/macos_artifacts.py:299` (`parse_log_export` normalizes a log export to JSON-able dicts), `:438` (`parse_logarchive_plist`); `docs/MACOS_ARTIFACTS.md:3-5` (module writes no files); `garbage_intel/api.py:553` (parse op `plist`, but no log-export op); proposal `...FUNCIONALIDADES.md:28795` | Normalized results are serializable, and plist parsing is API-exposed, but there is no explicit export flow for Unified Logs/plist analyses in the proposal formats. |
| 13 | macOS forensics — gerar relatório Unified Logs e plist | 28837-28917 | partial | `garbage_intel/report_sections.py:20-21` (no macOS section); `garbage_intel/macos_inventory.py:2231` (`parser_compatibility_report` — static version matrix); `garbage_intel/macos_forensics_extra.py:1910` (`analyze_diagnostic_reports`); proposal `...FUNCIONALIDADES.md:28876` | macOS report-like helpers describe parser compatibility/diagnostic summaries, not an analyst report over Unified Logs/plist content. |
| 14 | macOS forensics — indexar Unified Logs e plist | 28918-28998 | partial | `garbage_intel/db.py:1091-1098` (FTS5 sources: cases, entities, sources, evidence, observations, file analyses — no logs/plist); `garbage_intel/workspace.py:1030`; proposal `...FUNCIONALIDADES.md:28957` | Generic global-search index exists; no log/plist index keyed by timestamp, subsystem, plist key or source path. |
| 15 | macOS forensics — inventariar Unified Logs e plist | 28189-28269 | partial | `garbage_intel/macos_artifacts.py:487` (`read_logarchive_metadata`, G-0202 — plist property/timestamp inventory); `tests/test_macos_artifacts.py:200,215`; `garbage_intel/macos_inventory.py:2000` (`artifact_completeness_profile`, includes `unified_log`); `garbage_intel/macos_forensics_extra.py:1574` (`inventory_configuration_profiles`); proposal `...FUNCIONALIDADES.md:28228` | Tested inventory of logarchive plists plus a macOS-version completeness profile; no single flow inventories both Unified Logs events and plists with one stable key. |
| 16 | macOS forensics — validar Unified Logs e plist | 28270-28350 | partial | `garbage_intel/macos_artifacts.py:438,487-544` (malformed plist → `ValueError`, corrupt plists skipped with warnings); `tests/test_macos_artifacts.py:198,225,228,240`; `garbage_intel/macos_inventory.py:2191` (`validate_synthetic_fixtures`, G-0249); `garbage_intel/validation.py:55`; proposal `...FUNCIONALIDADES.md:28309` | Parser-level error handling and fixture validation exist; no schema validator returning per-record errors for log/plist exports. |
| 17 | macOS forensics — verificar integridade Unified Logs e plist | 29080-29160 | partial | `docs/MACOS_ARTIFACTS.md:167` ("Não assina, não verifica hash e não estabelece cadeia de custódia"); `garbage_intel/evidence.py:300` (`verify_evidence` for uploaded files); `README.md:21`; proposal `...FUNCIONALIDADES.md:29119` | The macOS module explicitly disclaims hashing/signing/custody; only whole-file evidence custody can cover an exported log/plist. |
| 18 | Áudio — acompanhar streams e espectrogramas | 35803-35883 | planned | `garbage_intel/db.py:416-421` (`media-forensics` registered `0.0.0`/`planned`: "only hashing and metadata exist today"); `docs/SNIPER.md:328` (FFmpeg/áudio "continua planejado"); `docs/AUDITORIA_PLATAFORMA.md:35`; proposal `...FUNCIONALIDADES.md:35842`; cluster `docs/implementation/BACKLOG_CLUSTERS.json:88597`; no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` for any audio/spectrogram implementation | No audio data model, decoder or watcher exists; generic `monitoring.py` cannot monitor a non-existent stream artifact. Consistent with agent 39's classification of the other FFmpeg/audio flows. |
| 19 | Áudio — classificar streams e espectrogramas | 35317-35397 | planned | same registry/doc evidence as #18 (`garbage_intel/db.py:416-421`, `docs/SNIPER.md:328`, `docs/AUDITORIA_PLATAFORMA.md:35`); proposal `...FUNCIONALIDADES.md:35356`; cluster `docs/implementation/BACKLOG_CLUSTERS.json:88720`; no Python/JS classifier for audio streams or spectrograms after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` | `classify_findings`/`categorise_defender_events` are other domains. No `needs_research`: agent 39 already audited FFmpeg availability/licensing and recorded it as an optional, not-integrated engine. |

No duplicates: all 19 verb+artifact pairs are distinct behaviors. The closest pairs — `comparar` vs
`correlacionar`, `validar` vs `verificar integridade`, `gerar relatório` vs `inventariar` — map to
different functions in the code (diff vs cross-artifact alignment; compile/semantic check vs digest
verification; sectioned report vs normalized inventory).

## Gaps

Status counts: **existing 2** (#3, #4), **partial 15** (#1, #2, #5–#17), **planned 2** (#18, #19),
rejected 0, needs_research 0.

**Top 3 gaps**

1. **No FFmpeg/audio layer at all** (#18, #19) — `media-forensics` is registered `planned`/`0.0.0`
   (`garbage_intel/db.py:416-421`); there is no stream/spectrogram model, decoder, classifier or
   monitor, and FFmpeg is explicitly listed as not integrated (`docs/SNIPER.md:328`,
   `docs/AUDITORIA_PLATAFORMA.md:35`). Any implementation must stay optional, offline-first and
   behind explicit operator consent, with bounded local bytes only.
2. **No domain-specific report/index/integrity flows for YARA** (#1, #2, #5) — reporting sections are
   case-oriented (`garbage_intel/report_sections.py:20-21`), FTS5 indexes only six record kinds
   (`garbage_intel/db.py:1091-1098`), and `yara_rule_metadata` records digests without verifying them.
   Missing: a YARA section selector, a rule/match index key, and a digest-verification verdict.
3. **Unified Logs/plist are parse-only; every other verb is generic or adjacent** (#6–#17) — only
   G-0201/G-0202/G-0203 (`garbage_intel/macos_artifacts.py`) read these artifacts and the module is
   not wired to the API (`garbage_intel/api.py:551,553` exposes `plist` parse but no log export/compare).
   Missing: a watcher (#6), a unified classifier (#7), log/plist compare and correlate flows (#8, #9),
   before/after change detection (#10), a stable explain operation (#11), explicit export in the nine
   proposal formats (#12), a macOS report section (#13), a log/plist index (#14), a combined inventory
   key (#15), a schema validator with per-record errors (#16), and artifact-level integrity checks —
   the module explicitly disclaims signing/hashing/custody (`docs/MACOS_ARTIFACTS.md:167`) (#17).

**Per-capability missing pieces (partial/planned)**

- #1 Gerar relatório YARA — add a YARA section to `reporting.py`/`report_sections.py` and wire
  `file_intel` YARA findings into it.
- #2 Indexar YARA — define an index key (rule name/tag/source hash/match) and add a bounded,
  provenance-preserving FTS source; rulesets are currently only stored, not indexed.
- #5 Verificar integridade YARA — compare recorded `source_sha256`/per-rule digests against an
  operator-supplied known-good value and report a verdict; do not treat a digest as reputation.
- #6 Acompanhar macOS — reuse `monitoring.py` scheduling for exported log/plist snapshots.
- #7 Classificar macOS — promote subsystem buckets and `classify_findings` labels into one taxonomy
  covering both artifacts.
- #8 Comparar macOS — expose a Unified Logs/plist compare operation in `/api/w3/macos/compare`.
- #9 Correlacionar macOS — add log↔plist correlation on exported fields (timestamps, process IDs),
  keeping the existing redaction of people and credentials.
- #10 Detectar alterações macOS — before/after diff of parsed log/plist snapshots.
- #11 Explicar macOS — turn parser `warnings` and evidence-vs-absence labels into reason-coded output.
- #12 Exportar macOS — explicit JSON Lines/CSV/JSON/etc. export of parsed logs and plists.
- #13 Gerar relatório macOS — a case report section for Unified Logs/plist analyses.
- #14 Indexar macOS — index parsed events/plist keys by timestamp, subsystem and source path.
- #15 Inventariar macOS — one stable dedup key spanning both artifacts (currently only
  `read_logarchive_metadata` + `artifact_completeness_profile` exist).
- #16 Validar macOS — schema validator with per-record errors for log/plist exports.
- #17 Verificar integridade macOS — artifact-level hash/verification step; today only whole-file
  evidence custody is available.
- #18/#19 Áudio — decide on an optional FFmpeg/ffprobe adapter (read-only, explicit consent, licensed
  dependency check), then define a stream/spectrogram record model before any verb can be built.

## Applied corrections

- YARA — inventariar regras e correspondências → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
