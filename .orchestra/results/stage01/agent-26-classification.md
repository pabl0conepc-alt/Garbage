# Stage 01 — audit agent 26 classification (slice 26/40)

Scope: `.orchestra/input/clusters/stage01-slice-26.md` — 19 distinct capabilities,
1539 backlog proposals (81 variants each). Audited against the local GARBAGE
repository only (README.md, docs/, garbage_intel/**, tools/**, web/**, tests/**).
No network calls; no source files modified.

## Classification

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Postura cloud — gerar relatório configurações e auditoria | 16201-16281 | existing | `garbage_intel/cloud_posture.py:1125` `summarize_securityhub_findings`, `:4186` `summarize_compartments`, `:1800` `summarize_flows`; tests `tests/test_w3_09a.py:311-328`, `tests/test_w3_09c.py`; docs `docs/CLOUD_AUDIT.md:1`, `docs/W3_09A.md:1`, `docs/W3_09B.md:1` | Offline summaries/reports of operator-supplied cloud config and audit findings; strong test + doc evidence. |
| 2 | Postura cloud — indexar configurações e auditoria | 16282-16362 | existing | `garbage_intel/cloud_posture.py:955` `load_config_report`, `:2010` `documents`, `:4901` `normalize_cloud_findings`, `:4803` `load_cspm_results`; tests `tests/test_w3_09a.py:246-251`, `tests/test_w3_09c.py:383-402`; docs `docs/W3_09C.md:1` | Normalizes/indexes exported AWS Config, CSPM and OCI records into reviewable structured data. |
| 3 | Postura cloud — inventariar configurações e auditoria | 15553-15633 | existing | `garbage_intel/cloud_posture.py:2352` `inventory_cloudfront`, `:3568` `inventory_gcp_firewall`, `:4347` `catalog_resources_by_region`, `:4403` `compare_inventories`, `:4502` `find_orphan_resources`; tests `tests/test_w3_09b.py:27,128`, `tests/test_w10_gap_09b.py`; docs `docs/W3_09B.md:1` | Inventories/catalogues cloud resources from local exports. |
| 4 | Postura cloud — validar configurações e auditoria | 15634-15714 | existing | `garbage_intel/cloud_posture.py:5136` `validate_audit_export_completeness`, `:1018` `compare_config_baseline`; tests `tests/test_w3_09c.py:460-500`, `tests/test_w3_09a.py:259-295`; docs `docs/W3_09C.md:1`, `docs/W10_GAP_09C.md:1` | Validates audit exports against operator expectations and detects config drift. |
| 5 | Postura cloud — verificar integridade configurações e auditoria | 16444-16524 | existing | `garbage_intel/cloud_posture.py:4572` `build_evidence_package` (per-file sha256 `:4640`, package digest `:4648`), `:5136` `validate_audit_export_completeness`; tests `tests/test_w3_09c.py:258-312,460-500`; docs `docs/W10_GAP_09C.md:1`, `docs/W4_WIRE_10.md:81` | Integrity covered by per-file/package hashing and completeness/duplicate detection. Note W4_WIRE_10 flags output_dir must never be the evidence dir. |
| 6 | Resposta endpoint — acompanhar artefatos e consultas VQL | 23167-23247 | needs_research | no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md`, `docs/**`; "Velociraptor"/"VQL" occur only in `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:17-18` and `docs/implementation/BACKLOG_CLUSTERS.json` metadata | No VQL/Velociraptor code or plan. Adjacent generic hunting notebook (`garbage_intel/hunt_notebook.py:1-16`) records queries/artefacts but never evaluates VQL. External tool availability/licence unknown. |
| 7 | Resposta endpoint — classificar artefatos e consultas VQL | 22681-22761 | needs_research | no implementation match (same paths as #6); `garbage_intel/static_triage.py:406` `classify_strings` is FLOSS strings, not VQL artefacts/queries | Tool availability/licence unknown; no VQL-aware classifier exists. |
| 8 | Resposta endpoint — comparar artefatos e consultas VQL | 22519-22599 | needs_research | no implementation match (same paths as #6); generic `garbage_intel/hunt_workbench.py:928` `diff_query_versions` compares generic query versions, not VQL artefacts | Not VQL/Velociraptor-aware. |
| 9 | Resposta endpoint — correlacionar artefatos e consultas VQL | 22600-22680 | needs_research | no implementation match (same paths as #6); `garbage_intel/temporal_hunt.py:543-756` correlates generic events, not VQL artefact/query results | Not VQL/Velociraptor-aware. |
| 10 | Resposta endpoint — detectar alterações artefatos e consultas VQL | 22762-22842 | needs_research | no implementation match (same paths as #6); `garbage_intel/hunt_notebook.py:288` `replay_query` detects dataset hash drift, generic only | Not VQL-aware. |
| 11 | Resposta endpoint — explicar artefatos e consultas VQL | 22843-22923 | needs_research | no implementation match (same paths as #6) | No VQL explanation capability; external tool unknown. |
| 12 | Resposta endpoint — exportar artefatos e consultas VQL | 22924-23004 | needs_research | no implementation match (same paths as #6); `garbage_intel/hunt_workbench.py:359` `export_hunt_records` exports generic hunt records, not VQL artefacts/queries | Not VQL-aware. |
| 13 | Resposta endpoint — gerar relatório artefatos e consultas VQL | 23005-23085 | needs_research | no implementation match (same paths as #6); `garbage_intel/hunt_workbench.py:735` `render_markdown_notebook` is generic hunt reporting | Not VQL-aware. |
| 14 | Resposta endpoint — indexar artefatos e consultas VQL | 23086-23166 | needs_research | no implementation match (same paths as #6) | No VQL artefact/query indexer; external tool unknown. |
| 15 | Resposta endpoint — inventariar artefatos e consultas VQL | 22357-22437 | needs_research | no implementation match (same paths as #6); host-artefact parsers (e.g. `garbage_intel/windows_artifacts.py`) parse OS artefacts but not Velociraptor VQL artefacts | Not VQL-aware. |
| 16 | Resposta endpoint — validar artefatos e consultas VQL | 22438-22518 | needs_research | no implementation match (same paths as #6) | No VQL validator; external tool unknown. |
| 17 | Resposta endpoint — verificar integridade artefatos e consultas VQL | 23248-23328 | needs_research | no implementation match (same paths as #6); `garbage_intel/hunt_notebook.py:59` `_digest`, `:273` `dataset_manifest` verify generic dataset hashes | Not VQL-aware. |
| 18 | SAST — acompanhar AST e fluxos de código | 7615-7695 | needs_research | no source-AST/code-flow analyser found after searching `garbage_intel/**`, `tools/**`, `tests/**`, `docs/**`; `garbage_intel/code_iac_audit.py:302,415` only *imports* Semgrep/Bandit output; `garbage_intel/sarif_code.py:129` `validate_sarif`; `garbage_intel/detection_lifecycle.py:462` `_eval_ast` is Sigma-condition AST, not source AST | External Semgrep/Bandit AST/code-flow capability and licence unknown; backlog explicitly states tool features are not assumed. |
| 19 | SAST — classificar AST e fluxos de código | 7129-7209 | needs_research | no AST/code-flow classifier found (same paths as #18); `code_iac_audit.py:563` `_is_security_rule` classifies imported findings only; `static_triage.py:406` `classify_strings` classifies strings, not code flows | Adjacent SAST-import/classification code exists but no AST or data/control-flow analysis. |

Duplicates within this slice: none. All 19 are distinct verb+domain pairs.

Security-policy screen: none of the 19 capabilities were rejected. All proposals are
offline flows over analyst-supplied files (`GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`
contexts/formats), so none involve people profiling, unauthorised access, third-party
exploitation, stealth collection or credential theft.

## Gaps

All 14 non-existing capabilities are `needs_research` (none are `partial` or `planned`):

- **#6-#17 — Resposta endpoint (artefatos e consultas VQL), 12 capabilities.** Missing:
  any Velociraptor/VQL artifact parser or query handling. The reference tool appears only
  in backlog metadata (`docs/implementation/BACKLOG_CLUSTERS.json`, backlog source lines
  17-18), never in `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` or design docs.
  Generic hunt/workbench helpers (`hunt_notebook.py`, `hunt_workbench.py`, `temporal_hunt.py`,
  `hunt_timeline.py`) cover query recording, version diffing, export, replay, dataset-hash
  integrity and timeline correlation for *opaque* statements, but none parse or evaluate VQL,
  so they do not satisfy the VQL-specific domain. Before implementing: confirm Velociraptor
  VQL artifact schema, licence/distribution constraints and an offline-only, read-only
  adapter contract (no live endpoint contact by default).
- **#18 — SAST — acompanhar AST e fluxos de código.** Missing: a source-code AST builder
  and data/control-flow tracker. Repo only imports finished SAST tool output
  (`code_iac_audit.py:302` `import_semgrep`, `:415` `import_bandit`, `:354` `import_codeql_sarif`;
  `sarif_code.py:307` `extract_regions`). `detection_lifecycle.py:462` `_eval_ast` is a
  Sigma-rule condition AST, unrelated to source code. Research Semgrep/Bandit AST/taint
  feature availability and licensing before implementation.
- **#19 — SAST — classificar AST e fluxos de código.** Missing: classification of AST nodes
  and code-flow findings. Adjacent helpers classify imported findings (`code_iac_audit.py:563`
  `_is_security_rule`) or FLOSS strings (`static_triage.py:406` `classify_strings`), but no
  AST/code-flow classifier exists. Same external-tool research dependency as #18.

## Applied corrections

- Postura cloud — indexar configurações e auditoria → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
