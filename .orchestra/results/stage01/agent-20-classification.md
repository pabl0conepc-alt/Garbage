# Stage 01 — audit slice 20 classification (agent 20)

Source slice: `.orchestra/input/clusters/stage01-slice-20.md` (19 distinct capabilities, 1539
backlog proposals: 11 "Linux forensics — journald e auth logs" + 8 "MISP — eventos e taxonomias").
Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
(the generated proposal dump `GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md` only restates the plan
and was not treated as implementation evidence). The two reference tools are inspiration only:
neither Plaso nor PyMISP is imported anywhere in `garbage_intel/**`; Plaso timeline data is
consumed as already-exported JSON/JSONL by `garbage_intel/temporal_hunt.py:1045` and MISP is
reached only through the analyst's own configured instance in `garbage_intel/cti_platforms.py`.
No capability here involves people search/profiling/correlation, unauthorized access,
exploitation, stealth collection or credential theft, so none is `rejected` on policy grounds.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Linux forensics — classificar journald e auth logs | 27541-27621 | partial | `garbage_intel/linux_artifacts.py:231` (`_build_journal_entry`: priority/unit/comm labels); `garbage_intel/unix_artifacts.py:371` (`parse_auth_log`, `AUTH_PROFILES`), `:682` (`parse_ssh_auth_log`), `:654` (`group_ssh_by_method`); `garbage_intel/temporal_hunt.py:325` (`_kind`) | Tested parsers emit category/priority labels and provenance (`tests/test_linux_artifacts.py`, `tests/test_w3_04a.py`, `docs/W3_04A.md`); no unified classifier/taxonomy over journald+auth logs. |
| 2 | Linux forensics — comparar journald e auth logs | 27379-27459 | partial | `garbage_intel/temporal_hunt.py:1067` (`compare_timelines`, provenance-separated, tested `tests/test_w3_19b.py:186`), `:711` (`compare_windows_logons`); `garbage_intel/unix_artifacts.py:901` (`compare_known_hosts`, other domain) | `compare_timelines(left="plaso", right="internal")` is the closest tested building block, but there is no dedicated journald↔auth.log comparison flow with a stable shared schema. |
| 3 | Linux forensics — correlacionar journald e auth logs | 27460-27540 | partial | `garbage_intel/linux_artifacts.py:566` (`reconstruct_boots`: journal+wtmp/btmp/lastlog, tested `tests/test_linux_artifacts.py:190`); `garbage_intel/temporal_hunt.py:954` (`temporal_pivot`), `:1459` (`group_by_temporal_signature`), `:756` (`authentication_sequence`), `:684` (`group_auth_events`, tested `tests/test_w3_19b.py:67`) | Correlation glue across journal and login artifacts and auth-event grouping are tested; `reconstruct_boots` does not consume `auth.log`, and no single function correlates journald+auth.log jointly. |
| 4 | Linux forensics — detectar alterações journald e auth logs | 27622-27702 | partial | `garbage_intel/temporal_hunt.py:1410` (`detect_event_duplicates`), `:543` (`detect_frequency_shifts`); `garbage_intel/unix_artifacts_ext.py:310` (`compare_snapshot_items`, other domain) | Generic event-level duplicate/frequency change detection exists; no before/after diff or change summary over journald/auth.log sources. |
| 5 | Linux forensics — explicar journald e auth logs | 27703-27783 | partial | `garbage_intel/temporal_hunt.py:1313` (`annotate_event`, tested `tests/test_w3_19b.py:257`), `:1351` (`review_timezone_divergence`); `garbage_intel/linux_artifacts.py:167` (`JournalParseResult.notes`); `garbage_intel/unix_artifacts.py:188` (`_note`) | Annotation/explanation primitives and parser notes exist; no dedicated "explain these logs" operation tying them together. |
| 6 | Linux forensics — exportar journald e auth logs | 27784-27864 | partial | `garbage_intel/linux_artifacts.py:176` (`parse_journal_export` reads `journalctl -o export`), `:231`; `garbage_intel/api.py:439,546` (`/api/w3/unix/auth`); `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON) | Journal-export parsing and generic serializers exist; no dedicated export of parsed journald+auth logs into the nine proposal formats (CSV/JSON/JSONL/Markdown/HTML/SQLite/SARIF/STIX 2/CycloneDX). |
| 7 | Linux forensics — gerar relatório journald e auth logs | 27865-27945 | partial | `garbage_intel/reporting.py:390` (`render_html_report`), `:659` (`render_markdown_report`), `:856` (`render_json_report`); `garbage_intel/dossier.py:1184` (section pattern, other domain) | Report engine is case-oriented; no journald/auth-log-specific section selector or report builder. |
| 8 | Linux forensics — indexar journald e auth logs | 27946-28026 | partial | `garbage_intel/parser_cache.py:111` (`make_key`); `garbage_intel/temporal_hunt.py:316` (`_event_id`, deterministic IDs); `README.md:49` (FTS5 workspace search, LIKE fallback) | Generic cache/index/stable IDs exist; no index keyed on journald/auth-log fields (boot ID, unit, timestamp, account). |
| 9 | Linux forensics — inventariar journald e auth logs | 27217-27297 | partial | `garbage_intel/unix_artifacts_ext.py:158,176` (journal + auth-log source paths), `:1952` (`checklist_for_family`), `:1960` (`build_artifact_checklist`); `garbage_intel/linux_artifacts.py:292` (`summarize_boot`) | Source checklists list journal/auth-log paths and boot summaries exist; no inventory of parsed journald/auth-log records with deterministic dedup and per-field provenance. |
| 10 | Linux forensics — validar journald e auth logs | 27298-27378 | partial | `garbage_intel/validation.py:55` (`clean_text`), `:497` (`json_records`), `:299` (`reject_unknown_fields`); `garbage_intel/temporal_hunt.py:1351` (`review_timezone_divergence`); `garbage_intel/linux_artifacts.py:7` (malformed records become notes) | Generic validation plus timezone review and tolerant parsing; no schema validator with per-record errors for journald/auth.log entries. |
| 11 | Linux forensics — verificar integridade journald e auth logs | 28108-28188 | partial | `garbage_intel/evidence.py:300` (`verify_evidence`, hash-chained custody); `garbage_intel/temporal_hunt.py:1410` (`detect_event_duplicates`); `garbage_intel/linux_artifacts.py:7,325` (truncation notes) | Generic evidence integrity and dedup exist; no log-level integrity proof (sequence gaps, truncation/tamper verdict) for journald and auth.log. |
| 12 | MISP — acompanhar eventos e taxonomias | 44551-44631 | partial | `garbage_intel/cti_platforms.py:431` (`_misp_lookup`, tested `tests/test_cti_platforms.py`), `:338` (`pushes`), `:553` (registered `misp` connector); `garbage_intel/monitoring.py:146,262` (`create_monitor`/`run_monitor`) | Own-MISP attribute lookup and generic scheduling exist; no watcher/diff over MISP events and no taxonomy data model to follow. |
| 13 | MISP — classificar eventos e taxonomias | 44065-44145 | partial | `garbage_intel/cti_export.py:491` (`_MISP_TYPES`), `:549` (`misp-galaxy:mitre-attack-pattern` tag, tested `tests/test_cti_export.py:102`); `garbage_intel/cti_platforms.py:82` (`_validate_misp_event`) | Attribute types/categories are assigned when building a MISP event and event structure is validated; no classifier for MISP events or taxonomies. |
| 14 | MISP — comparar eventos e taxonomias | 43903-43983 | partial | `garbage_intel/unix_artifacts_ext.py:310` (`compare_snapshot_items`, generic); `garbage_intel/temporal_hunt.py:1067` (`compare_timelines`, generic); no MISP-specific compare after searching `garbage_intel/**` | Only generic compare primitives exist; no comparison of MISP events or of taxonomies between instances/snapshots. |
| 15 | MISP — correlacionar eventos e taxonomias | 43984-44064 | partial | `garbage_intel/dossier.py:1167-1188` (own-MISP events correlated with an indicator in a report section); `garbage_intel/cti_platforms.py:424` (`_misp_attribute_page`, groups attributes by event) | Correlating a value to own-MISP events works for the dossier; no event↔taxonomy or taxonomy↔indicator correlation operation. |
| 16 | MISP — detectar alterações eventos e taxonomias | 44146-44226 | partial | `garbage_intel/cti_platforms.py:323` (`_push_record`), `:338` (`pushes` history); no MISP event/taxonomy diff after searching `garbage_intel/**` | Push history is recorded; no before/after diff or change summary for MISP events or taxonomies. |
| 17 | MISP — explicar eventos e taxonomias | 44227-44307 | partial | `garbage_intel/dossier.py:1167` ("what your own MISP holds" helper), `:1184` (report section); `garbage_intel/cti_platforms.py:424` | The dossier explains what own MISP knows about a value; no explanation of MISP events/taxonomies themselves or their meaning. |
| 18 | MISP — exportar eventos e taxonomias | 44308-44388 | partial | `garbage_intel/cti_export.py:500` (`build_misp`, tested `tests/test_cti_export.py:102`), `:327` (`_misp_distribution`), `:491` (`_MISP_TYPES`); `garbage_intel/reporting.py:234,856` | Tested `build_misp` exports a case **into** MISP JSON; no export **of** MISP events/taxonomies into the nine proposal formats. |
| 19 | MISP — gerar relatório eventos e taxonomias | 44389-44469 | partial | `garbage_intel/dossier.py:1184` ("Na sua base (MISP e OpenCTI)" section), `:1188`; `garbage_intel/reporting.py:390,659,856` | One dossier section reports own-MISP holdings; no generic MISP event/taxonomy report generator with section selection. |

No duplicates: all 19 verb+domain pairs are distinct. The closest pairs (comparar vs.
correlacionar, validar vs. verificar integridade, detectar alterações vs. acompanhar, classificar
vs. explicar) map to different functions/behaviour in the code, so none is a duplicate of another
row in this slice.

## Gaps

All 19 capabilities are `partial`: the repo has tested parsers/building blocks, but none is a
complete, domain-integrated flow for the verb over the named object.

- **#1 Classificar journald/auth logs (partial)** — no unified classifier/taxonomy; only per-parser
  priority/unit/category labels.
- **#2 Comparar journald/auth logs (partial)** — `compare_timelines` is generic; need a dedicated
  journald↔auth.log comparison with a shared stable schema and before/after summary.
- **#3 Correlacionar journald/auth logs (partial)** — `reconstruct_boots` joins journal with
  wtmp/btmp/lastlog but not `auth.log`; no single journald+auth.log correlation.
- **#4 Detectar alterações journald/auth logs (partial)** — no before/after diff or change summary
  over these log sources.
- **#5 Explicar journald/auth logs (partial)** — promote parser `notes` and `annotate_event` into a
  dedicated explain operation with stable reason codes.
- **#6 Exportar journald/auth logs (partial)** — no export of parsed results into the nine proposal
  formats; only journalctl-format parsing and generic report serializers.
- **#7 Gerar relatório journald/auth logs (partial)** — add a journald/auth-log section selector to
  `reporting.py`.
- **#8 Indexar journald/auth logs (partial)** — no index keyed on boot ID/unit/timestamp/account;
  reuse `parser_cache`/FTS5 with provenance and bounds.
- **#9 Inventariar journald/auth logs (partial)** — checklist paths and `summarize_boot` exist, but
  no parsed-record inventory with deterministic dedup and per-field provenance.
- **#10 Validar journald/auth logs (partial)** — no schema validator with per-record errors beyond
  generic `validation.py` and timezone review.
- **#11 Verificar integridade journald/auth logs (partial)** — no log-level integrity verdict
  (sequence gaps, truncation/tamper detection); only generic evidence custody and dedup.
- **#12 Acompanhar MISP eventos/taxonomias (partial)** — no watcher/diff over events and no local
  taxonomy model; only own-MISP attribute lookup plus generic scheduling.
- **#13 Classificar MISP eventos/taxonomias (partial)** — no taxonomy classifier; only type/category
  labels assigned during case→MISP export.
- **#14 Comparar MISP eventos/taxonomias (partial)** — no MISP-specific compare of events or
  taxonomies; generic compare primitives only.
- **#15 Correlacionar MISP eventos/taxonomias (partial)** — value→event correlation exists in the
  dossier, but no event↔taxonomy correlation.
- **#16 Detectar alterações MISP eventos/taxonomias (partial)** — push history only; no event or
  taxonomy change detection/summary.
- **#17 Explicar MISP eventos/taxonomias (partial)** — no explanation of events/taxonomies, only
  "what our MISP holds about a value" in the dossier.
- **#18 Exportar MISP eventos/taxonomias (partial)** — export direction is inverted (`build_misp`
  builds a case into MISP); no MISP-events/taxonomies→nine-formats export.
- **#19 Gerar relatório MISP eventos/taxonomias (partial)** — one dossier section only; no generic
  MISP event/taxonomy report builder.

Top three gaps: (1) the entire MISP "taxonomias" half of the domain has no data model or handling
anywhere in the repo (#12–#19), so every taxonomy-specific verb needs the taxonomy ingest/parse
layer first; (2) neither journald nor auth.log export/report/index/validate/integrity verbs have a
dedicated flow — only generic `reporting.py`, `parser_cache.py`, `validation.py` and `evidence.py`
building blocks (#6–#11); (3) no single operation combines journald **and** auth logs for compare /
correlate / change detection — the existing tested functions (`compare_timelines`,
`reconstruct_boots`, `group_auth_events`) each cover only one side (#2–#4).
