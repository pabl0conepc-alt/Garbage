# Stage 01 — audit slice 14 classification (agent 14)

Source slice: `.orchestra/input/clusters/stage01-slice-14.md` (19 distinct capabilities, 1539 proposals).

Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`.
The backlog dump (`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`) and
`docs/implementation/BACKLOG_CLUSTERS.json` were read only as evidence of a documented plan,
never as implementation. DefectDojo, GitPython/libgit2 and Keycloak/cloud APIs appear only as
"inspirado nas capacidades documentadas de …" in the generated proposals; no Python/JS source
imports them (`README.md:8`: stdlib-only, no third-party Python dependencies), so no capability
is `needs_research` — none requires an external tool or licence. All 81 variants of each
capability are limited to operator-supplied files, own labs, explicitly authorized assets,
stored collections or synthetic data (e.g. `...FUNCIONALIDADES.md:53461`, `:0001` in the
0001-0081 range, `:56215`); no capability involves search/enumeration/profiling/correlation of
people, unauthorized access, exploitation of third parties, stealth collection or credential
theft, so none is `rejected`. Git log parsing explicitly discards the reflog author
(`garbage_intel/local_app_artifacts.py:540`, `docs/W3_06C.md:38`) and IAM tooling masks sensitive
fields and never contacts an owner (`garbage_intel/cloud_posture.py:2591`,
`garbage_intel/vuln_lifecycle.py:1138`).

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Gestão de vulnerabilidades — gerar relatório achados e exceções | 54109-54189 | partial | `garbage_intel/vuln_lifecycle.py:3172` (`export_vex`), `:3212` (`export_cdx_vdr`), `:1275` (`age_report`), `:1390` (`recurring_report`), `:1645` (`vuln_coverage_report`); `garbage_intel/reporting.py:234,390,659,856`; `docs/W3_13B.md:6`, `docs/W3_13C.md`; `tests/test_w3_13c.py` | Tested VEX/VDR reports of decisions/exceptions (CycloneDX JSON) plus generic CSV/HTML/Markdown/JSON case renderers; no single findings+exceptions report builder covering the nine backlog formats. Not a duplicate of #3 (report vs inventory). |
| 2 | Gestão de vulnerabilidades — indexar achados e exceções | 54190-54270 | partial | `garbage_intel/vuln_lifecycle.py:399` (`FixEvidenceStore`), `:1024` (`TriageQueue`), `:1137` (`ExceptionRegistry`), `:1747` (`ImportLedger`); `garbage_intel/workspace.py:1608` (`sync_search_index`), `garbage_intel/db.py:1110-1113` (FTS5 covers cases/entities/sources/evidence only); `tests/test_w3_13b.py` | In-memory indexes keyed by finding id/package/advisory exist and are tested, but there is no persistent queryable index or per-field-provenance export for findings/exceptions. Not a duplicate of #3 (searchable index vs enumerated inventory). |
| 3 | Gestão de vulnerabilidades — inventariar achados e exceções | 53461-53541 | existing | `garbage_intel/vuln_import.py:150-170` (`Finding` with `raw_ref` provenance), `:56` (`FIELDS`), `:630` (`normalize`); `garbage_intel/vuln_lifecycle.py:949` (`group_findings`, stable fingerprint), `:1275` (`age_report`), `:1645` (`vuln_coverage_report`), `:1747` (`ImportLedger`); `docs/VULN_IMPORT.md:19-33`; `tests/test_vuln_import.py`, `tests/test_w3_13b.py` | Working, tested inventory of normalized findings with source reference per record, deterministic dedup and import ledger; `raw_ref` gives the reference-to-source-file required by the variants. |
| 4 | Gestão de vulnerabilidades — validar achados e exceções | 53542-53622 | existing | `garbage_intel/vuln_lifecycle.py:2357` (`validate_affected_range`), `:3005` (`is_valid`), `:3023` (`reevaluate_exceptions`), `:3074` (`validate_schema`), `:3309` (`validate_fixtures`); `garbage_intel/code_iac_audit.py:871` (`validate_baseline`); `docs/W3_13C.md`, `docs/VULN_IMPORT.md:71-79`; `tests/test_w3_13c.py`, `tests/test_vuln_import.py` | Tested schema/date/range/false-positive validation with per-record errors instead of exceptions; exception re-evaluation reopens only findings contradicted by new evidence. |
| 5 | Gestão de vulnerabilidades — verificar integridade achados e exceções | 54352-54432 | partial | `garbage_intel/vuln_lifecycle.py:1574` (`compare_scans`, before/after), `:3309` (`validate_fixtures`); `garbage_intel/supply_chain.py:718` (`verify_component_hashes`, SBOM only); `garbage_intel/evidence.py:300` (`verify_evidence`), `garbage_intel/custody.py:29` (hash-chained custody, `README.md:21`); `tests/test_w3_13c.py` | Before/after finding deltas and fixture/schema checks exist; generic SHA-256 custody covers evidence, not finding/exception records. No digest/baseline integrity verdict for the records themselves. |
| 6 | Git e histórico — acompanhar commits, branches, tags e diffs | 0811-0891 | partial | `garbage_intel/local_app_artifacts.py:531` (`parse_git_log`, G-0287; `old_oid`/`new_oid`/`operation`/`timestamp`), `:560` (operation counts); `docs/W3_06C.md:12`, `docs/W10_GAP_06C.md:23`; `tests/test_w3_06c.py:151,231`; `garbage_intel/monitoring.py:146,262` (generic saved-query watcher) | Tracks operations and OIDs from an operator-supplied Git log with UTC timestamps and author discarded; no live repository watcher and no branch/tag/diff tracking. |
| 7 | Git e histórico — classificar commits, branches, tags e diffs | 0325-0405 | partial | `garbage_intel/local_app_artifacts.py:497-523` (`_GIT_OPERATIONS`, `_git_operation`: commit/merge/branch/tag/rebase…); `garbage_intel/supply_chain.py:2145` (`list_action_refs`), `:2168` (`find_mutable_action_refs`), `:2188` (`analyze_workflow_permissions`); `garbage_intel/code_iac_audit.py:1543` (`terraform_modules`, git origin); `docs/W3_14B.md:35-36`, `docs/W3_06C.md:12`; `tests/test_w3_06c.py`, `tests/test_w3_14b.py` | Tested classification of reflog operations and CI `uses:` refs/permissions; no classifier that labels commit/branch/tag/diff records with reason codes and provenance. |
| 8 | Git e histórico — comparar commits, branches, tags e diffs | 0163-0243 | partial | `garbage_intel/supply_chain.py:2268` (`compare_pinned_action_sha`), `:2710` (`diff_lockfiles`), `:341` (`compare_sboms`), `:3383` (`compare_boms`); `garbage_intel/iac_code_audit.py:733` (`compare_findings`), `:785` (`compare_helm_releases`); `docs/W3_14B.md:36,38`, `docs/W3_15A.md:42`; `tests/test_w3_14b.py:89`, `tests/test_w3_15a.py` | Compares SHAs, lockfiles, SBOMs and findings; no side-by-side comparison of two commits/branches/tags with added/removed findings. |
| 9 | Git e histórico — correlacionar commits, branches, tags e diffs | 0244-0324 | partial | `garbage_intel/vuln_lifecycle.py:536` (`build_dependency_map`); `garbage_intel/supply_chain.py:1812` (`compare_build_release`), `:1141` (`associate_vex`), `:1321` (`import_slsa_provenance`); `garbage_intel/modules/correlation.py:20` (`correlate_indicators`); `docs/W3_13B.md`; `tests/test_w3_13b.py` | Generic artifact/provenance correlation primitives are tested; no commit↔branch↔tag↔diff correlation flow with per-field provenance. Correlation is of technical artifacts, not people. |
| 10 | Git e histórico — detectar alterações commits, branches, tags e diffs | 0406-0486 | partial | `garbage_intel/iac_code_audit.py:1996` (`parse_git_diff`, G-0750), `:2072` (`findings_in_diff`), `:1936` (`security_pr_view`, G-0749), `:660` (`detect_moved_duplicates`); `docs/W3_15B.md:42-43`, `docs/W4_WIRE_04.md:172`; `tests/test_w3_15b.py:420,448,454` | Tested unified-diff parsing (hunks, old/new lines) and findings-in-diff contextualization; covers diffs only, consumes supplied text rather than a live repo, and has no commit/branch/tag change detection. |
| 11 | Git e histórico — explicar commits, branches, tags e diffs | 0487-0567 | partial | `garbage_intel/local_app_artifacts.py:534,517` (operation labels); `garbage_intel/ai_agent.py:180`, `garbage_intel/assistant.py` (generic LLM side panel, `README.md:47`); `garbage_intel/cloud_posture.py:4011` (`_explain_change`, audit events only); no match after searching `garbage_intel/**`, `web/**`, `docs/**` for a git-history explainer | Operation labels and a generic AI assistant exist; no reason-coded explanation of commits/branches/tags/diffs tied to source fields. |
| 12 | Git e histórico — exportar commits, branches, tags e diffs | 0568-0648 | partial | `garbage_intel/reporting.py:234,390,659,856` (CSV/HTML/Markdown/JSON case renderers); `garbage_intel/api.py:556` (git inspect-copy returns JSON); `garbage_intel/reverse_export.py:343`; no match after searching `garbage_intel/**`, `tools/**`, `web/**` for a git-history exporter | Generic serializers only; no export flow for commit/branch/tag/diff records in the nine backlog formats. |
| 13 | Git e histórico — gerar relatório commits, branches, tags e diffs | 0649-0729 | partial | `garbage_intel/iac_code_audit.py:1936` (`security_pr_view`), `:2072` (`findings_in_diff`); `garbage_intel/reporting.py:390,659`; `garbage_intel/report_sections.py:46`; `docs/W3_15B.md:42`; `tests/test_w3_15b.py:420` | A tested PR/diff change report exists; no report section or API route that reports commits/branches/tags. Not a duplicate of #12 (report vs export). |
| 14 | Git e histórico — indexar commits, branches, tags e diffs | 0730-0810 | planned | `docs/implementation/BACKLOG_CLUSTERS.json` (ids 0730-0810); no match after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for a commit/branch/tag/diff index; closest `garbage_intel/supply_chain.py:3560` (`build_component_index`, components only) and `garbage_intel/db.py:1110-1113` (FTS5 over cases/entities/sources/evidence, not git) | Documented plan only; needs an OID/ref-keyed, bounded, provenance-preserving index. Not a duplicate of #15. |
| 15 | Git e histórico — inventariar commits, branches, tags e diffs | 0001-0081 | partial | `garbage_intel/local_app_artifacts.py:531` (records with `old_oid`/`new_oid`/`operation`/`timestamp`/`line`), `:560` (summary); `garbage_intel/supply_chain.py:2295` (`catalog_ci_workflows`, G-0676; repo→revision→file with SHA-256 digest); `garbage_intel/iac_code_audit.py:1996` (diff hunks); `docs/W3_06C.md:12`, `docs/W3_14B.md:33`; `tests/test_w3_06c.py:151`, `tests/test_w3_14b.py:40` | Inventories Git log operations and CI workflow revisions with provenance (line/path/digest); no general commit/branch/tag inventory in the nine backlog formats. Not a duplicate of #14 (inventory vs index). |
| 16 | Git e histórico — validar commits, branches, tags e diffs | 0082-0162 | partial | `garbage_intel/validation.py` (generic case-input validation); `garbage_intel/supply_chain.py:2145,2268` (ref/SHA validation); `garbage_intel/iac_code_audit.py:871` (`validate_baseline`); no match after searching `garbage_intel/**`, `tests/**` for a commit/branch/tag/diff record validator | Only adjacent ref/SHA and generic validators exist; no schema/per-record validation of git-history data. Not a duplicate of #17 (structural validity vs integrity verdict). |
| 17 | Git e histórico — verificar integridade commits, branches, tags e diffs | 0892-0972 | partial | `garbage_intel/supply_chain.py:2756` (`find_git_dependencies_without_immutable_ref`, G-0682), `:2268` (`compare_pinned_action_sha`, G-0679), `:718` (`verify_component_hashes`), `:1371` (`verify_provenance_subject`); `docs/W3_14B.md:36,39`; `tests/test_w3_14b.py:89,149` | Verifies immutable ref pinning (SHA) in dependencies/CI workflows, not commit object/ref integrity (e.g. fsck/GPG); generic evidence custody is a different object. |
| 18 | IAM organizacional — acompanhar roles e permissões | 56215-56295 | existing | `garbage_intel/cloud_audit.py:372` (`iam_change_sequence`, G-0402), `garbage_intel/cloud_posture.py:613` (`compare_iam_policies`, G-0405), `:2887` (`compare_azure_role_assignments`), `:3502` (`compare_org_policies`), `garbage_intel/cloud_native_audit.py:1954` (`rbac_changes`); `docs/CLOUD_AUDIT.md:11,57`, `docs/W3_09A.md:15`, `docs/W3_09B.md:23`; `tests/test_cloud_audit.py:136`, `tests/test_w3_09a.py:95`, `tests/test_w3_09b.py:346` | Tested time-ordered IAM change sequences and policy deltas from operator-supplied exports, with event provenance; no live Keycloak/cloud API connector (the proposals are import-driven). Not a duplicate of #19 (tracking vs classification). |
| 19 | IAM organizacional — classificar roles e permissões | 55729-55809 | existing | `garbage_intel/cloud_audit.py:448` (`expand_iam_policy`, G-0403), `garbage_intel/cloud_posture.py:529` (`detect_broad_wildcards`, G-0404), `:3309` (`analyze_gcp_iam_bindings`, G-0430), `:2762` (`catalog_service_principals`, G-0424), `:4260` (`analyze_oci_policy`), `garbage_intel/supply_chain.py:2188` (`analyze_workflow_permissions`); `docs/CLOUD_AUDIT.md:12,83`, `docs/W3_09A.md:14`, `docs/W3_09B.md:23`; `tests/test_cloud_audit.py:175`, `tests/test_w3_09a.py:42`, `tests/test_w3_09b.py:346` | Tested classification/expansion of roles, bindings, wildcards and declared permissions from exports, with unresolved patterns kept visible; no live Keycloak connector. Not a duplicate of #18. |

No duplicates: all 19 verb+object pairs are distinct. The closest pairs were checked — #2/#3
(index vs inventory of findings), #8/#10 (comparar vs detectar alterações for git), #14/#15
(index vs inventory for git), #16/#17 (validar vs verificar integridade for git) and #18/#19
(acompanhar vs classificar for IAM). In each case the code paths or required semantics differ,
so none is marked as a duplicate.

## Gaps

Status counts: `existing` 4 (#3, #4, #18, #19), `partial` 14 (#1, #2, #5–#13, #15–#17),
`planned` 1 (#14), `rejected` 0, `needs_research` 0.

**Gestão de vulnerabilidades (3 partial)**

- #1 `54109-54189` gerar relatório — need a findings+exceptions report builder that joins
  `Finding` lists, `TriageQueue` decisions and `ExceptionRegistry` flags and emits the nine
  proposal formats; today only VEX/VDR CycloneDX JSON and generic case-report renderers exist.
- #2 `54190-54270` indexar — need a persistent, bounded index keyed by finding/exception id with
  per-field provenance and source-file reference; current registries are in-memory per call and
  FTS5 (`db.py:1110-1113`) does not cover them.
- #5 `54352-54432` verificar integridade — need an integrity verdict for finding/exception
  records against a declared digest or baseline; `compare_scans` is a semantic delta and
  hash-chained custody (`custody.py:29`) protects evidence only.

**Git e histórico (11 partial, 1 planned)**

- #6 `0811-0891` acompanhar — need a watcher/diff flow over stored Git history (branch/tag/diff
  as well as log); `parse_git_log` reads one supplied log file and `monitoring.py` watches saved
  intel queries, not repositories.
- #7 `0325-0405` classificar — need a classifier over commit/branch/tag/diff records with reason
  codes and provenance; `_git_operation` only labels reflog operation verbs.
- #8 `0163-0243` comparar — need deterministic comparison of two commits/branches/tags; current
  comparators operate on SHAs, lockfiles, SBOMs and findings.
- #9 `0244-0324` correlacionar — need a commit↔branch↔tag↔diff graph with declared scope;
  `build_dependency_map`/`compare_build_release` correlate technical artifacts, not Git history.
- #10 `0406-0486` detectar alterações — `parse_git_diff`/`findings_in_diff` cover diffs well, but
  not commit/branch/tag change detection or a live-repo diff input.
- #11 `0487-0567` explicar — need a reason-coded explainer for Git history records; only
  operation labels and a generic AI assistant are available.
- #12 `0568-0648` exportar — need a Git-history exporter in the nine formats; generic
  `reporting.py` renderers have no Git records to serialize.
- #13 `0649-0729` gerar relatório — `security_pr_view` reports changes in a PR/diff; need a
  report section and API route covering commits/branches/tags.
- #14 `0730-0810` indexar (planned) — no code at all: need an OID/ref-keyed bounded index with
  provenance; FTS5 excludes Git-derived data and `build_component_index` indexes components only.
- #15 `0001-0081` inventariar — need a general commit/branch/tag inventory with stable dedup
  keys, per-field provenance and source-file reference; `catalog_ci_workflows` inventories only
  CI workflow revisions and `parse_git_log` only reflog operations.
- #16 `0082-0162` validar — need a validator with per-record errors for commit/branch/tag/diff
  structures; only generic case validation and ref/SHA checks exist.
- #17 `0892-0972` verificar integridade — need commit-object/ref integrity verification; current
  code verifies immutable dependency/CI ref pinning (`compare_pinned_action_sha`,
  `find_git_dependencies_without_immutable_ref`) but not Git object integrity.

**IAM organizacional (no gaps that block `existing`; one scope note)**

- #18/#19 are implemented offline from operator exports. If live governance is required later,
  a Keycloak/cloud-API connector and a scheduled IAM watcher would still be missing; the current
  `monitoring.py` schedules saved queries only. This is outside the import-driven proposals.

**Cross-cutting**

Every partial/planned capability would need a module-registry entry, API route, UI view and
tests before the nine output formats (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown,
CycloneDX, STIX) are reachable. All work must remain offline, bounded and limited to
operator-supplied or explicitly authorized data; reflog authors and IAM owners must continue to
be excluded, and no live third-party API call may be added without the existing privacy gates.
