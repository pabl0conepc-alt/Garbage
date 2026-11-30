# Stage 01 — audit slice 01 classification (agent 01)

Source slice: `.orchestra/input/clusters/stage01-slice-01.md` (19 capabilities).
Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
(excluding the generated backlog proposal dump, which only restates the plan). The two
reference tools are inspiration only: `scikit-learn` is **not** imported anywhere in
`garbage_intel/**` (verified: no `import sklearn` / `scikit-learn` match in any `.py`),
and Prefetch/Amcache/LNK are parsed by native GARBAGE stdlib readers rather than by
Autopsy. No capability in this slice involves people, unauthorized access, exploitation,
stealth collection or credential theft, so none is `rejected` on policy grounds.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Anomalias — acompanhar séries temporais | 59131-59211 | partial | `garbage_intel/monitoring.py:146` (`create_monitor`), `:262` (`run_monitor`); `docs/MONITORING_SCHED.md`; `web/views-analytics.js:79` (period selector) | Generic scheduled monitoring with between-run diffs exists, but no flow that monitors an anomaly/time-series series as such. Backlog: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:59170`. |
| 2 | Anomalias — classificar séries temporais | 58645-58725 | planned | no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a time-series classifier; only backlog `...FUNCIONALIDADES.md:58684` and `docs/implementation/BACKLOG_CLUSTERS.json:160` | No classifier for temporal series; `categorise_defender_events`/`classify_flows` are other domains. scikit-learn is deliberately absent (no third-party deps). |
| 3 | Anomalias — comparar séries temporais | 58483-58563 | existing | `garbage_intel/temporal_hunt.py:1067` (`compare_timelines`), `:622` (`compare_task_periodicity`); `tests/test_w3_19b.py:192`; `docs/W3_19B.md` | Tested, deterministic, provenance-preserving timeline comparison. |
| 4 | Anomalias — correlacionar séries temporais | 58564-58644 | existing | `garbage_intel/temporal_hunt.py:1459` (`group_by_temporal_signature`), `:543` (`detect_frequency_shifts`); `tests/test_w3_19b.py:148,321`; `README.md:34` ("correlação") | Event/timeline correlation with declared tolerance; no people correlation. |
| 5 | Anomalias — detectar alterações séries temporais | 58726-58806 | existing | `garbage_intel/static_triage.py:1209` and `garbage_intel/malware_triage.py:1168` (`analyze_timestamp_anomalies`); `garbage_intel/temporal_hunt.py:543`; `tests/test_w3_17a.py:353`, `tests/test_w3_19b.py:29` | Anomaly/change detection on temporal data with explicit explanations. |
| 6 | Anomalias — explicar séries temporais | 58807-58887 | partial | `garbage_intel/temporal_hunt.py:1313` (`annotate_event`), `:1351` (`review_timezone_divergence`); `garbage_intel/static_triage.py:1210` (anomalies "com explicação") | Annotation/explanation primitives exist; no dedicated explain-a-series flow tying them together. |
| 7 | Anomalias — exportar séries temporais | 58888-58968 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON); `web/views-analytics.js:108` (`/api/analytics`) | Generic export/serialization and analytics data exist; no explicit time-series export artifact. |
| 8 | Anomalias — gerar relatório séries temporais | 58969-59049 | partial | `garbage_intel/reporting.py:390` (`render_html_report`), `:659`, `:856`; `README.md:46` (Reports) | Report engine is case-oriented; time-series section selection is not implemented. |
| 9 | Anomalias — indexar séries temporais | 59050-59130 | partial | `README.md:49` (FTS5 global search); `garbage_intel/parser_cache.py`; `garbage_intel/workspace.py` search | Generic indexing/caching exists; no time-series index keyed by timestamp/signature. |
| 10 | Anomalias — inventariar séries temporais | 58321-58401 | partial | `garbage_intel/temporal_hunt.py:38-59` (`import_plaso_timeline`, `import_timesketch_results`, `record_parser_versions`); `docs/W3_19B.md` | Import of timeline data exists; a stable inventory/dedup of series is not exposed as a flow. |
| 11 | Anomalias — validar séries temporais | 58402-58482 | partial | `garbage_intel/validation.py:55` (`clean_text`), `:497` (`json_records`); `garbage_intel/temporal_hunt.py:1351` (`review_timezone_divergence`); `garbage_intel/api.py` acquisition preflight `assert_parseable` | Generic input validation + timezone review; no series-schema validator with per-record errors. |
| 12 | Anomalias — verificar integridade séries temporais | 59212-59292 | partial | `garbage_intel/temporal_hunt.py:1410` (`detect_event_duplicates`); `README.md:21` (hash-chained custody) | Dedup/unknown reporting exists; no series-level integrity proof (only generic evidence custody). |
| 13 | Artefatos Windows — acompanhar Prefetch/Amcache/LNK | 27055-27135 | partial | `garbage_intel/monitoring.py:146,262`; `garbage_intel/api.py:541` (W3 windows artifacts route) | Monitoring is for saved queries; no watcher over Prefetch/Amcache/LNK artifacts. |
| 14 | Artefatos Windows — classificar Prefetch/Amcache/LNK | 26569-26649 | partial | `garbage_intel/windows_forensics.py:507,899,1398` (format-identifying parsers); `:325` (`categorise_defender_events`, other domain) | Parsers emit `format` labels; no dedicated classifier/taxonomy for these three artifacts. |
| 15 | Artefatos Windows — comparar Prefetch/Amcache/LNK | 26407-26487 | existing | `garbage_intel/windows_forensics.py:630` (`compare_prefetch_inventory`), `:1635` (`compare_hive_snapshots`); `tests/test_w3_03a.py:197,295`; `docs/W3_03A.md:20,27` | Tested comparisons of Prefetch inventories and Amcache hives. |
| 16 | Artefatos Windows — correlacionar Prefetch/Amcache/LNK | 26488-26568 | partial | `garbage_intel/windows_forensics.py:630` (prefetch↔executable path matching); `garbage_intel/windows_artifacts_ext.py:1543` (`correlate_usb_drive_letters`); `garbage_intel/temporal_hunt.py:110,113` (PLASO presets) | Correlation glue exists but no single function correlates Prefetch+Amcache+LNK together. |
| 17 | Artefatos Windows — detectar alterações Prefetch/Amcache/LNK | 26650-26730 | partial | `garbage_intel/windows_forensics.py:1635` (`compare_hive_snapshots`), `:172` (`detect_record_gaps`); `garbage_intel/windows_artifacts_advanced.py:442` (`diff_audit_policy`), `:1207` (`diff_appx_inventories`) | Change/diff detection on Amcache hives and adjacent artifacts; no Prefetch/LNK before-after diff. |
| 18 | Artefatos Windows — explicar Prefetch/Amcache/LNK | 26731-26811 | partial | `docs/W3_03A.md:35` (every function returns explanatory `notes`); `garbage_intel/modules/file_intel.py:1484-1517` (LNK findings with meaning/signal/not); `garbage_intel/modules/legacy_formats.py:517` | Explanation metadata is produced by parsers; no standalone "explain" operation. |
| 19 | Artefatos Windows — exportar Prefetch/Amcache/LNK | 26812-26892 | partial | `garbage_intel/api.py:541` (JSON-served W3 ops); `garbage_intel/reporting.py:856` (JSON export); `garbage_intel/windows_artifacts_advanced.py:1664` (`export_evtx_bookmarks`, adjacent) | Parser results are JSON-able and served; no dedicated export of Prefetch/Amcache/LNK analyses in the nine proposal formats. |

No duplicates: all 19 verbs+domains are distinct; the closest pairs (comparar vs.
correlacionar; validar vs. verificar integridade; detectar alterações vs. acompanhar)
perform different operations in the code.

## Gaps

- **#1 Acompanhar séries temporais (partial)** — add a time-series/anomaly monitoring flow that
  records runs and diffs series values; reuse `monitoring.py` scheduling primitives.
- **#2 Classificar séries temporais (planned)** — no implementation. Needs a stdlib-only
  classifier; adding scikit-learn would break the "no third-party Python dependencies" design,
  so feasibility/approach requires a decision (kept as planned, not rejected).
- **#6 Explicar séries temporais (partial)** — wire `annotate_event` and anomaly reasons into a
  single explain operation with stable reason codes.
- **#7 Exportar séries temporais (partial)** — expose an explicit series export in the proposal
  formats (CSV/JSON/JSON Lines/Markdown/HTML/SQLite/SARIF/STIX/CycloneDX) rather than relying on
  the generic report/API serializers.
- **#8 Gerar relatório séries temporais (partial)** — add a time-series section selector to
  `reporting.py`.
- **#9 Indexar séries temporais (partial)** — no timestamp/signature index; define an index key
  and reuse FTS5/parser_cache carefully (bounded, provenance-preserving).
- **#10 Inventariar séries temporais (partial)** — expose timeline import as an inventory with
  deterministic dedup/stable keys and per-field provenance.
- **#11 Validar séries temporais (partial)** — add a series-schema validator with per-record
  errors, beyond generic `validation.py` and timezone review.
- **#12 Verificar integridade séries temporais (partial)** — add a series-level integrity check
  (ordering, gaps, dedup, provenance hash) with a reported verdict.
- **#13 Acompanhar Prefetch/Amcache/LNK (partial)** — no artifact watcher; monitoring currently
  covers saved queries only.
- **#14 Classificar Prefetch/Amcache/LNK (partial)** — define and implement a classification
  taxonomy for these artifacts (currently only format labels from parsers).
- **#16 Correlacionar Prefetch/Amcache/LNK (partial)** — no cross-artifact correlation joining
  Prefetch, Amcache and LNK into one result.
- **#17 Detectar alterações Prefetch/Amcache/LNK (partial)** — only Amcache hive snapshot diffs
  exist; add before/after diff and change summary for Prefetch and LNK.
- **#18 Explicar Prefetch/Amcache/LNK (partial)** — promote parser `notes`/finding semantics into
  a dedicated explain operation.
- **#19 Exportar Prefetch/Amcache/LNK (partial)** — no dedicated export path for these analyses
  in the nine proposal formats.

Top three gaps: (1) no time-series classifier and no feasible scikit-learn path without violating
the stdlib-only design (#2); (2) generic infrastructure exists but no domain-specific
monitoring/export/report flows for series or Windows artifacts (#1, #7, #8, #13, #19); (3) no
cross-artifact correlation and no Prefetch/LNK change detection (#16, #17).

## Applied corrections

- Artefatos Windows — comparar Prefetch/Amcache/LNK → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
