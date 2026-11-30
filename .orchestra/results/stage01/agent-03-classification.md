# Stage 01 — audit slice 03 classification (agent 03)

Source slice: `.orchestra/input/clusters/stage01-slice-03.md` (19 capabilities, 1539 backlog
proposals). Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`,
`tests/**` with grep/glob and inspected the behavior of every candidate, not just names. The
proposal dump `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md` is a generated plan,
not implementation evidence; per-capability first-proposal lines are cited only where no code was
found. Reference tools (`actionlint`/`zizmor`, `capa`/`FLOSS`) are inspiration only: no Python
module in this repo imports or launches them; the implemented pattern is offline parsing of text
or JSON supplied by the operator. No capability in this slice involves search/enumeration/
profiling/correlation of people, unauthorized access, exploitation of third parties, stealth
collection or credential theft, so none is `rejected` on policy grounds.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | CI/CD — comparar workflows e pipelines | 18631-18711 | partial | `garbage_intel/supply_chain.py:2268` (`compare_pinned_action_sha`, compares two caller-supplied SHAs only); `:2284-2293` (`_workflow_file` sha256/metadata); `garbage_intel/iac_code_audit.py:1996` (`parse_git_diff`, generic file diff) | Compares pinned action SHAs and catalog metadata, but there is no whole-workflow or pipeline-to-pipeline comparison operation. |
| 2 | CI/CD — correlacionar workflows e pipelines | 18712-18792 | planned | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for workflow/pipeline correlation; only generic `garbage_intel/modules/correlation.py:20` (`correlate_indicators`, indicators not workflows) and backlog `...FUNCIONALIDADES.md:18670+` | No cross-workflow/pipeline correlation (shared actions, triggers, permissions) exists. Generic indicator correlation is not applied to CI data. |
| 3 | CI/CD — detectar alterações workflows e pipelines | 18874-18954 | partial | `garbage_intel/iac_code_audit.py:1996` (`parse_git_diff`), `:2072` (`findings_in_diff`); `garbage_intel/supply_chain.py:2284` (per-file sha256 in catalog) | A generic unified-diff parser can read workflow changes and catalog digests can show drift, but no dedicated before/after workflow change detector exists. |
| 4 | CI/CD — explicar workflows e pipelines | 18955-19035 | partial | `garbage_intel/iac_code_audit.py:1678` (`analyze_ci_workflow` → findings with `detail`, `severity`, `location`); `garbage_intel/supply_chain.py:2188` (`analyze_workflow_permissions` → entries/summary); `docs/W3_14B.md:34` | Findings explain individual risks; no single "explain this workflow" operation with stable reason codes or narrative output. |
| 5 | CI/CD — exportar workflows e pipelines | 19036-19116 | partial | `garbage_intel/supply_chain.py:2295` (`catalog_ci_workflows`), `:1980-1984` (`_Record__w3_14b.as_dict` JSON-ready serialization); `docs/W4_WIRE_04.md:140` (`/api/supply-chain/workflows`, catalog mode) | Catalog output is serializable and text is accepted only inline; no explicit workflow/pipeline exporter for the proposal formats (JSON Lines/CSV/SARIF/etc.). |
| 6 | CI/CD — gerar relatório workflows e pipelines | 19117-19197 | partial | `garbage_intel/iac_code_audit.py:1678` (`analyze_ci_workflow` returns `findings` + `summary`); `garbage_intel/supply_chain.py:2188` (`PermissionReport`); `garbage_intel/reporting.py:234,390,659,856` (generic CSV/HTML/Markdown/JSON renderers) | Report-shaped analyses and generic renderers exist; no workflow-specific report builder/section selector. |
| 7 | CI/CD — indexar workflows e pipelines | 19198-19278 | partial | `garbage_intel/supply_chain.py:2295` (`catalog_ci_workflows` keys by repo → revision → path); `:2284-2293` (sha256, jobs, uses, permissions per file); `tests/test_w3_14b.py:40-56` | duplicate-of #8 (inventariar workflows): the same catalog supplies the keyed digest structure; no separate searchable workflow index. |
| 8 | CI/CD — inventariar workflows e pipelines | 18469-18549 | existing | `garbage_intel/supply_chain.py:2295` (`catalog_ci_workflows`, deterministic inventory with digest, lines, jobs, `uses:`); `tests/test_w3_14b.py:40-56`; `docs/W3_14B.md:33`; `docs/W4_WIRE_04.md:140` | Tested, deterministic, inline-text-only inventory; no remote repository access. |
| 9 | CI/CD — validar workflows e pipelines | 18550-18630 | existing | `garbage_intel/iac_code_audit.py:1678` (`analyze_ci_workflow`: permissions, privileged triggers, unpinned actions, secrets); `tests/test_w3_15b.py:348-371`; `garbage_intel/supply_chain.py:2188` (`analyze_workflow_permissions`); `tests/test_w3_14b.py:61-73`; `garbage_intel/reliability_assurance.py:647` (`check_ci_config`) | Multiple tested static validators exist (no `actionlint`/`zizmor` binary is run). |
| 10 | CI/CD — verificar integridade workflows e pipelines | 19360-19440 | partial | `garbage_intel/supply_chain.py:2268` (`compare_pinned_action_sha`: match/mismatch/invalid/missing); `:2284-2293` (sha256 per workflow file); `docs/W3_14B.md:36`; `tests/test_w3_14b.py:89-96` | Verifies caller-supplied digests and action pins; no end-to-end tamper check or integrity report over workflow exports/versions. |
| 11 | Capacidades de malware — acompanhar features estáticas | 51355-51435 | partial | `garbage_intel/capa_import.py:321` (`compare_capa` across two report versions); `garbage_intel/monitoring.py:146,262` (generic saved-query monitoring with diffs); `docs/CAPA_IMPORT.md:72-93` | Snapshot-to-snapshot diff exists; no continuous tracking/monitoring flow for static features over time. |
| 12 | Capacidades de malware — classificar features estáticas | 50869-50949 | partial | `garbage_intel/malware_triage.py:351` (`classify_strings`, FLOSS strings by encoding), `:1403` (`classify_sensitive_imports`); `garbage_intel/capa_import.py:192-242` (preserves `namespace`, `attack`, `confidence`, no classifier); `docs/W3_17A.md:14,25` | Classifiers exist for strings and PE imports only; capa capabilities are preserved, not classified into a taxonomy. |
| 13 | Capacidades de malware — comparar features estáticas | 50707-50787 | existing | `garbage_intel/capa_import.py:321` (`compare_capa`: added/removed/unchanged/changed, deterministic ordering); `tests/test_capa_import.py:189,216`; `docs/CAPA_IMPORT.md:72-93` | Tested comparison of two CAPA reports; identity `(namespace, rule)`, evidence/confidence diff is explicitly not a behavior proof. |
| 14 | Capacidades de malware — correlacionar features estáticas | 50788-50868 | planned | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for correlation of CAPA/FLOSS features; only generic `garbage_intel/modules/correlation.py:20` (`correlate_indicators`); backlog `...FUNCIONALIDADES.md:50746+` | No cross-feature correlation (rule ↔ ATT&CK ↔ evidence ↔ sample) is implemented. Indicator correlation is exact-value and not applied to CAPA reports. |
| 15 | Capacidades de malware — detectar alterações features estáticas | 50950-51030 | existing | `garbage_intel/capa_import.py:321-362` (`compare_capa` emits `added`, `removed`, `changed` plus `counts`); `tests/test_capa_import.py:189,216`; `docs/CAPA_IMPORT.md:8,85-93` | duplicate-of #13 (comparar features estáticas): the same tested `compare_capa` is the change-detection operation. |
| 16 | Capacidades de malware — explicar features estáticas | 51031-51111 | partial | `garbage_intel/capa_import.py:245-286` (`capability_evidence`: addresses, descriptions, `summary`, `confirmed=False`, `is_confirmation=False`, mandatory `limitation`); `tests/test_capa_import.py:146`; `docs/CAPA_IMPORT.md:54-70` | Displays and summarizes one rule's evidence safely, but produces no richer explanation of what a feature means; confidence is never inferred. |
| 17 | Capacidades de malware — exportar features estáticas | 51112-51192 | planned | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for CAPA/FLOSS export; `docs/CAPA_IMPORT.md:3,12-19` documents import-only scope; backlog `...FUNCIONALIDADES.md:51112+` | No exporter from normalized capabilities/evidence to the nine proposal formats; no CAPA route in `garbage_intel/api.py:606-609`. |
| 18 | Capacidades de malware — gerar relatório features estáticas | 51193-51273 | partial | `garbage_intel/static_triage.py:4497` (`static_coverage_report`, explicit examined/not-examined); `tests/test_w3_17c.py:290`; `garbage_intel/capa_import.py:192-242` (report-shaped import with `total`, `warnings`, `limitation`); `garbage_intel/reporting.py:390,659,856` | Coverage report and report-shaped data exist; no CAPA/FLOSS-specific report generator that renders capabilities, evidence and confidence together. |
| 19 | Capacidades de malware — indexar features estáticas | 51274-51354 | partial | `garbage_intel/reverse_static.py:3829` (`index_strings`: section/offset index); `tests/test_w3_16b.py:515`; `garbage_intel/static_triage.py:4408` (`static_indicator_catalog`); `tests/test_w3_17c.py:261`; `garbage_intel/malware_triage.py:256` (`associate_offsets_with_sections`) | String-level and catalog indexes exist; no index keyed by CAPA rule/namespace/ATT&CK with stable lookup for static features. |

No capability was classified solely on a module/function name: `workflow_to_json`
(`garbage_intel/acquisition_workflow.py:1668`) refers to acquisition workflows, not CI/CD, and
`run_pipeline` (`garbage_intel/runtime_reliability.py:1000`) is a reliability-assurance runner, not
a CI/CD workflow parser; neither was used as evidence. Duplicates are #7 of #8 and #15 of #13.

## Gaps

- **#1 Comparar workflows (partial)** — add a whole-workflow/pipeline comparison (jobs, steps,
  triggers, permissions, `uses:`) with stable keys; today only `compare_pinned_action_sha` and
  generic diff parsing exist.
- **#2 Correlacionar workflows (planned)** — no implementation. Needs an offline correlation of
  workflows/pipelines (e.g. shared actions, refs, jobs) without contacting repositories; requires
  a scope/limits decision before implementation.
- **#3 Detectar alterações workflows (partial)** — wire `parse_git_diff` and catalog digests into a
  workflow-specific before/after change report with per-line provenance.
- **#4 Explicar workflows (partial)** — add one explain operation with stable reason codes;
  current findings are per-issue and have no narrative aggregation.
- **#5 Exportar workflows (partial)** — expose an explicit exporter for workflow analyses in the
  proposal formats instead of relying on `as_dict()`/API serialization.
- **#6 Gerar relatório workflows (partial)** — add a workflow report section builder on top of the
  generic `reporting.py` renderers.
- **#7 Indexar workflows (partial)** — add a real lookup index (by repo/revision/path/action ref),
  beyond the catalog structure shared with #8.
- **#10 Verificar integridade workflows (partial)** — add integrity verification over workflow
  exports/versions (digest drift, tamper evidence), not just two supplied SHAs.
- **#11 Acompanhar features estáticas (partial)** — add scheduled tracking of CAPA/FLOSS feature
  snapshots; `compare_capa` supplies the diff primitive, `monitoring.py` the cadence.
- **#12 Classificar features estáticas (partial)** — add a classifier for CAPA capabilities
  (namespace/ATT&CK mapping) alongside the existing string/import classifiers.
- **#14 Correlacionar features estáticas (planned)** — no implementation. Needs offline
  rule ↔ ATT&CK ↔ evidence ↔ sample correlation with explicit limits; keep indicators-only
  correlation (`modules/correlation.py`) from being represented as feature correlation.
- **#16 Explicar features estáticas (partial)** — enrich `capability_evidence` summary with
  stable, non-confirmatory reason codes; preserve `confirmed=False` and `limitation`.
- **#17 Exportar features estáticas (planned)** — no implementation. Add an export adapter for
  normalized CAPA capabilities/evidence; import-only today, no API route.
- **#18 Gerar relatório features estáticas (partial)** — add a CAPA/FLOSS report builder combining
  capabilities, evidence, confidence and coverage limitations.
- **#19 Indexar features estáticas (partial)** — add an index keyed by CAPA rule/namespace/ATT&CK;
  existing `index_strings`/`static_indicator_catalog` cover strings and indicator families only.
