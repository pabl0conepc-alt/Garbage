# Stage 01 — audit slice 15 classification (agent 15)

Source slice: `.orchestra/input/clusters/stage01-slice-15.md` (19 capabilities, 10 IAM +
9 IDS). Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`,
`web/**`, `tests/**` for IAM role/permission and IDS alert/event behavior
(`keycloak|iam|role|permission|rbac|policy|cloudtrail`, `suricata|eve|ids|alert|signature|flow_id`).
The reference tools are inspiration only: `keycloak` appears **only** in the generated
backlog files (`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`,
`docs/implementation/BACKLOG_CLUSTERS.json`); no Python module imports or invokes
Keycloak or Suricata, and no live cloud API is contacted — all 19 flows are offline
readings of operator-supplied exports. `DEVELOPMENT_STATUS.md:67` explicitly lists
"Authentication, roles, TLS or remote deployment" as not implemented for the *server*,
but that is distinct from the offline IAM-export analysis classified here.
All 19 capabilities operate on analyst-supplied files and correlate technical
roles/permissions or alerts/events,
not people; none involves person search/profiling, unauthorized access, exploitation,
stealth collection or credential theft, so none is `rejected`. No capability depends on
an unavailable third-party tool or license, so none is `needs_research`.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | IAM organizacional — inventariar roles e permissões | 55405-55485 | partial | `garbage_intel/cloud_posture.py:2762` (`catalog_service_principals`), `:3309` (`analyze_gcp_iam_bindings`), `:1321` (`catalog_kms_keys`); `docs/W3_09B.md:23,29`; `tests/test_w3_09b.py:346` | Inventory-shaped output exists per provider (service principals + declared permissions, GCP bindings + roles per member, KMS key policies), but there is no single roles+permissions inventory with per-field provenance/source-file reference or JSON Lines output, and no Keycloak reader. |
| 2 | IAM organizacional — validar roles e permissões | 55486-55566 | partial | `garbage_intel/cloud_audit.py:448,435` (`expand_iam_policy`, `_check_universe`); `garbage_intel/cloud_posture.py:529` (`detect_broad_wildcards`), `:5136` (`validate_audit_export_completeness`); `docs/W3_09A.md:14`; `docs/W3_09C.md:27`; `tests/test_w3_09a.py:42` | Validates IAM statements against a supplied action/resource universe, flags broad wildcards and checks export completeness. No dedicated roles/permissions schema validator with per-field error records. |
| 3 | IAM organizacional — comparar roles e permissões | 55567-55647 | existing | `garbage_intel/cloud_posture.py:613` (`compare_iam_policies`), `:2887` (`compare_azure_role_assignments`); `garbage_intel/cloud_native_audit.py:2083` (`compare_rbac`); `docs/W3_09A.md:15`, `docs/W3_09B.md:24`, `docs/W3_10A.md:57`; `tests/test_w3_09a.py:95,110`, `tests/test_w3_09b.py:251`, `tests/test_w3_10a.py` | Tested, deterministic before/after comparison of IAM policies, Azure role assignments and K8s RBAC (added/removed/changed, effective wildcard expansion). Representative for comparison behavior; no Keycloak variant. |
| 4 | IAM organizacional — correlacionar roles e permissões | 55648-55728 | partial | `garbage_intel/cloud_posture.py:3309` (`analyze_gcp_iam_bindings`, `by_member` roles), `:1216` (`analyze_access_findings`); `garbage_intel/cloud_native_audit.py:2025` (`broad_cluster_bindings`); `docs/W3_09B.md:29`, `docs/W3_10A.md:56` | Binding↔role↔scope correlation glue exists per provider, but no unified cross-provider role/permission correlation and no per-field provenance. Correlation is of access-control objects, not people. |
| 5 | IAM organizacional — detectar alterações roles e permissões | 55810-55890 | existing | `garbage_intel/cloud_audit.py:372` (`iam_change_sequence`); `garbage_intel/cloud_native_audit.py:1954` (`rbac_changes`); `docs/CLOUD_AUDIT.md:11,57`, `docs/W3_10A.md:55`; `tests/test_cloud_audit.py:136,159`, `tests/test_w3_10a.py:401` | Tested chronological IAM/RBAC change sequences with `requestParameters` and redacted user names. Distinct from #3: #3 diffs two snapshots, #5 reconstructs an audit-event timeline; not a duplicate. |
| 6 | IAM organizacional — explicar roles e permissões | 55891-55971 | partial | `garbage_intel/cloud_audit.py:448` (`expand_iam_policy`: explicit actions/resources, `unresolved`, `warnings`); `garbage_intel/cloud_posture.py:4967` (`describe_cloud_records`), `:4260` (`analyze_oci_policy`); `docs/CLOUD_AUDIT.md:12,83`, `docs/W3_09C.md:25` | Expansion and description produce reviewable explanations, but there is no standalone explain operation tying wildcards, principals and source evidence into one report with stable reason codes. |
| 7 | IAM organizacional — exportar roles e permissões | 55972-56052 | partial | `garbage_intel/cloud_posture.py:4572` (`build_evidence_package`: copies originals with per-file SHA-256); `tools/evidence_export.py`; `garbage_intel/reporting.py:856` (generic JSON export) | Can package/export source exports and generic JSON, but no dedicated export of analyzed roles/permissions in the proposal formats (notably JSON Lines). |
| 8 | IAM organizacional — gerar relatório roles e permissões | 56053-56133 | partial | `garbage_intel/cloud_posture.py:1125` (`summarize_securityhub_findings`), `:4967` (`describe_cloud_records`); `garbage_intel/reporting.py:390` (`render_html_report`); `README.md:46` (Reports) | Summary/description builders and a case-oriented report engine exist; no IAM roles/permissions report section or selector. |
| 9 | IAM organizacional — indexar roles e permissões | 56134-56214 | partial | `garbage_intel/cloud_posture.py:1321` (`catalog_kms_keys`), `:2762` (`catalog_service_principals`), `:4347` (`catalog_resources_by_region`); `garbage_intel/cloud_native_audit.py:1997` (`_rbac_index`); `docs/W3_09C.md:18` | Catalog/index-shaped outputs exist, but no stable per-field index key over roles/permissions with provenance, and FTS5 (`garbage_intel/db.py`) indexes case records only. |
| 10 | IAM organizacional — verificar integridade roles e permissões | 56296-56376 | partial | `garbage_intel/cloud_posture.py:4572,4640,4648` (evidence package + SHA-256 manifest), `:5136` (`validate_audit_export_completeness`); `docs/W3_09C.md:21,27`; `garbage_intel/evidence.py` (generic custody) | Hashes and completeness checks cover the *export files*, not the integrity/consistency of the declared roles and permissions (no verdict on dangling/inherited/duplicate grants). |
| 11 | IDS — acompanhar alertas e eventos | 40663-40743 | partial | `garbage_intel/detection_lifecycle.py:1745` (`list_alerts`), `:1749` (`alert_frequency`), `:1948` (`active_suppressions`); `garbage_intel/monitoring.py:146,262`; `docs/W3_18A.md:31` | Alert registry and frequency views exist; `monitoring.py` schedules intel queries, not a watcher over IDS alert streams. |
| 12 | IDS — classificar alertas e eventos | 40177-40257 | partial | `garbage_intel/capture_review.py:756` (`import_eve_json`: groups by `signature_id` with category/severity); `garbage_intel/detection_lifecycle.py:1836` (`noisy_rules`); `docs/W3_11C.md:32`; `tests/test_w3_11c.py:268` | Groups/classifies EVE alerts by signature, category and severity, but no taxonomy/classifier for alert-event records as such (`noisy_rules` classifies rules, not alerts). |
| 13 | IDS — comparar alertas e eventos | 40015-40095 | existing | `garbage_intel/detection_lifecycle.py:3307` (`compare_sensor_alerts`); `garbage_intel/capture_review.py:908` (`compare_captures`); `docs/W3_18B.md:33`, `docs/W3_11C.md:34`; `tests/test_w3_18b.py:388` | Tested comparison of alerts from multiple sensors for the same flow (consistent/divergent/single_sensor) and flow-set comparison; preserves individual records, no fusion. |
| 14 | IDS — correlacionar alertas e eventos | 40096-40176 | existing | `garbage_intel/capture_review.py:828` (`correlate_eve`: groups EVE records by `flow_id`); `garbage_intel/detection_lifecycle.py:901,972` (`parse_correlation_rule`, `correlation_windows`); `docs/W3_11C.md:33`, `docs/W3_18A.md:21-22`; `tests/test_w3_11c.py:276,286` | Tested Suricata EVE flow correlation and Sigma correlation-rule parsing; keeps each event with signature IDs and timestamps. Correlation is by flow, not between people. |
| 15 | IDS — detectar alterações alertas e eventos | 40258-40338 | partial | `garbage_intel/detection_lifecycle.py:3432` (`ruleset_drift`), `:3307` (`compare_sensor_alerts`: divergent flows), `:1362` (`diff_conversion`); `docs/W3_18B.md:35` | Detects drift in approved vs. observed rulesets and divergence across sensors, but no before/after diff of alert-event records with per-field change reasons. Distinct from #13. |
| 16 | IDS — explicar alertas e eventos | 40339-40419 | partial | `garbage_intel/detection_lifecycle.py:3226` (`import_ids_alerts`: `raw`, `warnings`, references), `:3387` (`capture_context`); `docs/W3_18B.md:32,34`; `tests/test_w3_18b.py:363` | Preserves signature revision, metadata and sensor/ruleset context with explicit warnings for missing fields; no dedicated explain operation with stable reason codes. |
| 17 | IDS — exportar alertas e eventos | 40420-40500 | partial | `garbage_intel/capture_review.py:1501` (`export_flow_metadata`: CSV/JSON/minimal Parquet), `:1534` (`provenance_hashes`); `garbage_intel/detection_lifecycle.py:4043` (`export_package`); `docs/W3_11C.md:39`, `docs/W3_18B.md:44` | Exports flow metadata and rule packages; no dedicated alert/event export in JSON Lines with per-field source references. |
| 18 | IDS — gerar relatório alertas e eventos | 40501-40581 | partial | `garbage_intel/detection_lifecycle.py:1749` (`alert_frequency`), `:1798` (`rules_without_alerts`), `:1836` (`noisy_rules`), `:793` (`attack_mapping`); `docs/W3_18A.md:32-34` | Several report-shaped dictionaries exist, but no single alerts/events report builder or section; `rules_without_alerts`/`noisy_rules` explicitly do not classify alerts. |
| 19 | IDS — indexar alertas e eventos | 40582-40662 | partial | `garbage_intel/capture_review.py:878` (`_flow_index`), `:828` (`correlate_eve` signature ID sets); `garbage_intel/detection_lifecycle.py:1745` (`list_alerts` registry); `docs/W3_11C.md:33` | Flow index and alert registry exist in memory/local JSON, but no persisted alerts/events index keyed by flow/signature with provenance. |

No duplicates: all 19 verb+domain pairs are distinct in the code. The closest pairs
(#3 comparar vs #5 detectar alterações; #13 comparar vs #15 detectar alterações) use
different primitives — snapshot diff vs. chronological audit-event reconstruction —
so neither is marked a duplicate. Status counts: **4 existing, 15 partial, 0 planned,
0 rejected, 0 needs_research**.

## Gaps

- **#1 Inventariar roles e permissões (partial)** — add a single offline inventory over Keycloak/cloud-API exports with stable dedup keys, per-field provenance/source-file reference and JSON Lines output; current code covers providers separately.
- **#2 Validar roles e permissões (partial)** — add a roles/permissions schema validator emitting per-record errors, beyond broad-wildcard detection and action-universe expansion.
- **#4 Correlacionar roles e permissões (partial)** — unify binding↔role↔permission correlation across AWS/Azure/GCP/OCI/K8s with declared (never guessed) inheritance and per-field provenance.
- **#6 Explicar roles e permissões (partial)** — wire `expand_iam_policy`, `describe_cloud_records` and binding inheritance into one explain operation with stable reason codes.
- **#7 Exportar roles e permissões (partial)** — expose an explicit roles/permissions export artifact (JSON Lines among the proposal formats) rather than only packaging raw exports.
- **#8 Gerar relatório roles e permissões (partial)** — add an IAM sections selector to `reporting.py`/`report_sections.py` consuming role/permission findings.
- **#9 Indexar roles e permissões (partial)** — define and persist an index keyed by role/permission with provenance; FTS5 currently indexes case records only.
- **#10 Verificar integridade roles e permissões (partial)** — add a role/permission-level integrity verdict (dangling/inherited/duplicate grants, ordering, hash of the declared model), not just SHA-256 of source files.
- **#11 Acompanhar alertas e eventos (partial)** — add a watcher/tracking flow over imported IDS alerts; `monitoring.py` only tracks intel queries.
- **#12 Classificar alertas e eventos (partial)** — add an alert-event taxonomy/classifier; `import_eve_json` only groups by signature/category/severity.
- **#15 Detectar alterações alertas e eventos (partial)** — add a before/after alert-event diff with per-field change reasons; existing code detects ruleset drift and sensor divergence instead.
- **#16 Explicar alertas e eventos (partial)** — add a standalone explain operation with stable reason codes over signature revisions, metadata and capture context.
- **#17 Exportar alertas e eventos (partial)** — add a JSON Lines alert/event export carrying per-field source references; current exports cover flow metadata and rule packages.
- **#18 Gerar relatório alertas e eventos (partial)** — add a single alerts/events report builder; current functions return isolated frequency/noise/coverage dictionaries.
- **#19 Indexar alertas e eventos (partial)** — persist a flow/signature alert index with provenance instead of an in-memory flow index and local alert registry.

Common cross-cutting gap for all 15 partial items: the backlog template asks for a
flow over analyst-supplied files/directories **with per-field provenance and a source-file
reference and JSON Lines output**; every related implementation returns in-memory
dictionaries (or CSV/Parquet/JSON packages) and none of the 19 flows has a Keycloak or
Suricata adapter. Adding these is feasible without new dependencies or network access.
