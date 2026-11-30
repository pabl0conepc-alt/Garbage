# Stage 01 — audit slice 27 classification (agent 27)

Source slice: `.orchestra/input/clusters/stage01-slice-27.md` (19 capabilities, 1539 backlog proposals).

Method: searched `README.md`, `DEVELOPMENT_STATUS.md`, `docs/**` (notably `W3_14A.md`,
`W3_14B.md`, `W3_15A.md`, `W3_15B.md`, `SBOM.md`, `W3_INDEX.md`), `garbage_intel/**`
(notably `code_iac_audit.py`, `iac_code_audit.py`, `sarif_code.py`, `supply_chain.py`,
`sbom.py`, `detection_lifecycle.py`, `api.py`), `tools/**`, `web/**` and `tests/**`.
The two reference tools are inspiration only: no Python file imports or invokes Semgrep,
Bandit or Syft; GARBAGE imports their **JSON/SARIF output** and implements the analysis
natively with stdlib (`docs/W3_15A.md:18-33`, `docs/W3_14A.md:118-121`).
Capability taxonomy was confirmed against `docs/implementation/BACKLOG_CLUSTERS.json` and
`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`.
No capability in this slice involves people, profiling, unauthorized access, exploitation,
stealth collection or credential theft — none is `rejected` on policy grounds. All SAST/SBOM
flows operate on analyst-supplied or operator-provided files and are offline.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | SAST — comparar AST e fluxos de código | 6967-7047 | existing | `garbage_intel/code_iac_audit.py:733` (`compare_findings`: new/resolved/persistent by rule+path+message, `line_changed`); `tests/test_w3_15a.py:255`; `docs/W3_15A.md:41`; also `garbage_intel/detection_lifecycle.py:3891` (`compare_rule_asts`) | Tested before/after comparison of normalized Semgrep/Bandit/CodeQL findings; comparable AST-rule diff exists in area 18. Compares finding identities rather than raw data-flow graphs. |
| 2 | SAST — correlacionar AST e fluxos de código | 7048-7128 | partial | `garbage_intel/code_iac_audit.py:2040` (`analyze_cloudformation`: Ref/GetAtt/DependsOn validation), `:354` (`import_codeql_sarif`: query↔database refs); no `correlat*` function after searching `garbage_intel/code_iac_audit.py`, `garbage_intel/iac_code_audit.py`, `garbage_intel/sarif_code.py` | Reference-linking glue exists but no single operation correlating AST nodes with code/data flows. Distinct from #1 (diff vs relationship linking). |
| 3 | SAST — detectar alterações AST e fluxos de código | 7210-7290 | existing | `garbage_intel/code_iac_audit.py:660` (`detect_moved_duplicates`: unchanged/moved/ambiguous/introduced, `line_delta`); `docs/W3_15A.md:37`; tests imported in `tests/test_w3_15a.py:14` | Domain-specific, deterministic change detection on SAST findings; ambiguous candidates never guessed. |
| 4 | SAST — explicar AST e fluxos de código | 7291-7371 | partial | `garbage_intel/code_iac_audit.py:660-730` (move classifications with reasons), `:871-926` (`validate_baseline` returns per-entry `reasons`), `:184` (`_finding` keeps rule/severity/message); `docs/W3_15A.md:30-33` | Explanation primitives (reason codes, normalized messages) exist; no dedicated "explain SAST finding / AST flow" operation. |
| 5 | SAST — exportar AST e fluxos de código | 7372-7452 | partial | `garbage_intel/api.py:488` (`/api/w3/code-audit/import`); `garbage_intel/iac_code_audit.py:1430` (`export_secret_findings`, adjacent domain); `garbage_intel/reporting.py:856` (generic JSON) | Results are JSON-serializable and served over the API, but no SAST-specific export in the nine proposal formats (CSV, JSON Lines, SARIF, SQLite, STIX 2, CycloneDX, …). |
| 6 | SAST — gerar relatório AST e fluxos de código | 7453-7533 | partial | `garbage_intel/code_iac_audit.py:1431` (`summarize_terraform_plan`, IaC only); `garbage_intel/iac_code_audit.py:1809` (`license_report`), `:1936` (`security_pr_view`); `garbage_intel/reporting.py:390` (case-oriented report) | Summary/report functions exist for adjacent IaC/secrets data; no SAST/AST report generator or section selector. |
| 7 | SAST — indexar AST e fluxos de código | 7534-7614 | partial | `garbage_intel/code_iac_audit.py:219` (`_identity`), `:230` (`_finding_key`), `:799` (`create_baseline` SHA-256-short identity), `:741-746` (in-run finding index) | Stable keys/baseline identities exist; no persistent searchable index of AST nodes or code flows. FTS5 (`README.md:49`) indexes case entities only. |
| 8 | SAST — inventariar AST e fluxos de código | 6805-6885 | partial | `garbage_intel/code_iac_audit.py:1289` (`terraform_inventory`), `:2395` (`inventory_ansible_dependencies`); `garbage_intel/iac_code_audit.py:1247` (`inventory_iac_dependencies`); `garbage_intel/code_iac_audit.py:302,415` (Semgrep/Bandit importers with counts) | IaC/dependency inventories and finding counts exist; no dedicated inventory of AST nodes or code-flow graphs. |
| 9 | SAST — validar AST e fluxos de código | 6886-6966 | existing | `garbage_intel/code_iac_audit.py:871` (`validate_baseline`: per-entry reasons, ISO date, staleness); `garbage_intel/sarif_code.py:129` (`validate_sarif`); `garbage_intel/code_iac_audit.py:1579` (`validate_provider_constraints`); `tests/test_w3_15a.py:283`; `docs/W3_15A.md:48` | Tested, domain-specific validation returning structured problem reports instead of raising per record. |
| 10 | SAST — verificar integridade AST e fluxos de código | 7696-7776 | partial | `garbage_intel/detection_lifecycle.py:2493` (`verify_detection_package`, adjacent); `README.md:21` (hash-chained evidence custody); no AST integrity check after searching `garbage_intel/code_iac_audit.py`, `garbage_intel/sarif_code.py` | Generic package/evidence integrity exists; no AST/code-flow integrity proof (digest, ordering, provenance) for SAST results. |
| 11 | SBOM CycloneDX — acompanhar componentes e dependências | 3727-3807 | partial | `garbage_intel/supply_chain.py:341` (`compare_sboms`), `:2710` (`diff_lockfiles`), `:3383` (`compare_boms`), `:1812` (`compare_build_release`); `garbage_intel/monitoring.py:146,262` (generic schedules) | Snapshot-to-snapshot diffs exist; no continuous SBOM/component tracker tied to a saved monitor or timeline. |
| 12 | SBOM CycloneDX — classificar componentes e dependências | 3241-3321 | existing | `garbage_intel/supply_chain.py:3087,3093` (`component_origin`/`annotate_component_origins`: declared/inferred/unknown), `:911` (`check_license_policy`: allow/deny/review), `:1547` (`classify_provenance`: signed/unsigned/invalid/unverifiable), `:3517` (`filter_sbom_by_scope`: production/development) | Tested classification taxonomies over component/dependency metadata (`tests/test_w3_14b.py:227`, `docs/W3_14B.md:45,54`). |
| 13 | SBOM CycloneDX — comparar componentes e dependências | 3079-3159 | existing | `garbage_intel/supply_chain.py:341` (`compare_sboms`: added/removed/updated/unchanged, versionless identity), `:3383` (`compare_boms`), `:2912` (`compare_package_metadata`); `tests/test_w3_14a.py:226`; `docs/W3_14A.md:23` | Tested, deterministic comparison; duplicate detection is candidate-only and keeps distinct identifiers. |
| 14 | SBOM CycloneDX — correlacionar componentes e dependências | 3160-3240 | existing | `garbage_intel/supply_chain.py:441` (`build_dependency_graph`: CycloneDX `dependencies`/SPDX `relationships`/`parent_bom_ref`, `transitive()`, cycles, missing refs), `:759` (`find_multi_identifier_components`), `:1634` (`compare_attestation_materials`); `tests/test_w3_14a.py:259`; `docs/W3_14A.md:24` | Domain-specific correlation of components into dependency graphs and alias/digest matches. No people correlation. |
| 15 | SBOM CycloneDX — detectar alterações componentes e dependências | 3322-3402 | existing | `garbage_intel/supply_chain.py:2710` (`diff_lockfiles`: added/removed/updated/unchanged), `:341` (`compare_sboms`), `:3590` (`sbom_diff_text`), `:1812` (`compare_build_release`); `docs/W3_14B.md:38` | Tested change detection across lockfiles, BOMs, attestation materials and build/release. |
| 16 | SBOM CycloneDX — explicar componentes e dependências | 3403-3483 | partial | `garbage_intel/supply_chain.py:3590` (`sbom_diff_text`, readable diff for PR review), `:3130` (`report_components_without_verifiable_origin`), `:506` (`find_unidentified_components`), `:550` (`completeness`) | Reason-bearing issue records and a textual diff exist; no unified "explain this component/dependency" operation. |
| 17 | SBOM CycloneDX — exportar componentes e dependências | 3484-3564 | partial | `garbage_intel/supply_chain.py:3517` (`filter_sbom_by_scope`: "exporta SBOM filtrado", returns `SbomDocument`); `garbage_intel/reporting.py:856` (generic JSON); `docs/W3_14B.md:54` | Domain-specific filtered SBOM export exists in memory; no serializer/file/API export in the nine proposal formats. |
| 18 | SBOM CycloneDX — gerar relatório componentes e dependências | 3565-3645 | partial | `garbage_intel/supply_chain.py:1003` (`license_obligations`), `:911` (`check_license_policy`), `:3483` (`assess_provenance_transparency`), `:3590` (`sbom_diff_text`); `garbage_intel/reporting.py:390` (case-oriented) | Narrow summary records exist; no single SBOM report with section selection or the proposal output formats. |
| 19 | SBOM CycloneDX — indexar componentes e dependências | 3646-3726 | existing | `garbage_intel/supply_chain.py:3560` (`build_component_index`: stable key, reuse count, projects), `:607` (`normalize_identifier`), `:677` (`component_identifiers`); `tests/test_w3_14b.py:378`; `docs/W3_14B.md:55` | Tested domain-specific component index with deterministic keys and reuse counts. |

No duplicates: all 19 verb+domain pairs are distinct. `comparar` vs `correlacionar` (diff vs
relationship linking), `detectar alterações` vs `acompanhar` (one-time diff vs continuous
tracking) and `indexar` vs `inventariar` (lookup key vs enumeration) perform different
operations; SAST and SBOM rows share verbs but operate on different domains.

## Gaps

- **#2 Correlacionar AST e fluxos de código (partial)** — add a single operation joining SAST
  finding/AST references with code-flow (caller/callee, taint path) data; only reference
  validation (`analyze_cloudformation`) and query↔database links exist today.
- **#4 Explicar AST e fluxos de código (partial)** — promote reason codes from
  `detect_moved_duplicates`/`validate_baseline` into a dedicated explain flow with stable
  reason identifiers per AST node/flow.
- **#5 Exportar AST e fluxos de código (partial)** — wire SAST findings to the nine proposal
  formats (CSV, CycloneDX, HTML, JSON, JSON Lines, Markdown, SARIF, SQLite, STIX 2.1);
  currently only JSON-serializable dicts and an import API route exist.
- **#6 Gerar relatório AST e fluxos de código (partial)** — no SAST/AST report section in
  `reporting.py`; existing summaries are IaC/secret-specific.
- **#7 Indexar AST e fluxos de código (partial)** — no persistent AST/code-flow index; reuse
  the baseline identity keys (`_identity`, `_finding_key`) as a bounded, provenance-preserving
  index rather than FTS5 case records.
- **#8 Inventariar AST e fluxos de código (partial)** — no AST/code-flow inventory; only IaC
  resource inventories and per-rule finding counts.
- **#10 Verificar integridade AST e fluxos de código (partial)** — add a digest/ordering/
  provenance check for SAST result sets, beyond generic evidence custody and detection-package
  verification.
- **#11 Acompanhar componentes e dependências (partial)** — no ongoing SBOM tracking: between
  snapshot diffs (`compare_sboms`, `diff_lockfiles`, `compare_boms`) exist but are not tied to a
  saved monitor or to a per-component timeline.
- **#16 Explicar componentes e dependências (partial)** — unify `sbom_diff_text` and the
  reason-bearing issue records into a per-component/dependency explanation operation.
- **#17 Exportar componentes e dependências (partial)** — `filter_sbom_by_scope` returns an
  in-memory `SbomDocument`; add serialization/export of filtered SBOMs in the proposal formats.
- **#18 Gerar relatório componentes e dependências (partial)** — add a unified SBOM report
  (components, dependencies, licenses, completeness, provenance) with section selection.

Top three cross-cutting gaps: (1) no continuous SBOM/component tracking (#11) — only pairwise
diffs; (2) no AST-level correlation, explanation or index for SAST (#2, #4, #7) — the code
consumes Semgrep/Bandit findings but does not model AST nodes or data-flow graphs; (3) no
domain-specific export or unified report for either SAST or SBOM (#5, #6, #17, #18) — outputs
remain in-memory dicts or narrow summaries despite the nine declared proposal formats.

## Applied corrections

- SBOM CycloneDX — indexar componentes e dependências → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
