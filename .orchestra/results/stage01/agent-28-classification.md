# Stage 01 — agent 28 classification (slice 28/40)

Scope: 19 distinct capabilities, 1539 backlog proposals (SBOM CycloneDX 3 verbs,
SBOM SPDX 12 verbs, STIX/TAXII 4 verbs). Each capability represents 81 surface
variants (9 contexts x 9 output formats); the verdict applies to all of them.

All proposals share the offline shape "fluxo para arquivos e diretórios fornecidos
pelo analista; inspirado nas capacidades documentadas de {Syft/CycloneDX CLI,
SPDX tools, stix2/taxii2-client}; com proveniência por campo e referência ao
arquivo de origem; saída: CSV/JSON/JSON Lines/Markdown/HTML/SQLite/SARIF/CycloneDX/STIX 2".
The named tools are inspiration only: GARBAGE implements equivalent stdlib-only,
offline readers/analyzers, so no capability depends on an unavailable external
tool or licence. None of the capabilities involves people search, enumeration,
profiling, correlation of people, unauthorized access, exploitation, stealth
collection or credential theft — no `rejected` status is warranted.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | SBOM CycloneDX — inventariar componentes e dependências | 2917-2997 | existing | `garbage_intel/sbom.py:526` `import_cyclonedx_json`, `:698` `import_cyclonedx_xml` (componentes); `garbage_intel/supply_chain.py:441` `build_dependency_graph` (dependências, G-0655); `docs/SBOM.md:9-14,27-38`; `docs/W3_14A.md:24`; `tests/test_sbom.py`, `tests/test_w3_14a.py:265` | Offline enumeration of CycloneDX components plus transitive dependency reconstruction from `dependencies`. |
| 2 | SBOM CycloneDX — validar componentes e dependências | 2998-3078 | existing | `garbage_intel/sbom.py:305` `_validate_schema`, `:210` `CYCLONEDX_JSON_SCHEMA`, `:230` `CYCLONEDX_XML_SCHEMA`, applied at `:526`/`:698`; `docs/SBOM.md:68-87`; `tests/test_sbom.py` (invalid format/version/schema cases) | Declared local JSON-Schema subset + XML rules; no remote schema download; per-record `ValidationError`. |
| 3 | SBOM CycloneDX — verificar integridade componentes e dependências | 3808-3888 | existing | `garbage_intel/supply_chain.py:718` `verify_component_hashes` (G-0660), `:284` `_digest_status`, `:222` `as_sbom_document`; `docs/W3_14A.md:29,122-124`; `tests/test_w3_14a.py:348,351` | Compares declared hashes to operator-supplied bytes with `match`/`mismatch`/`missing-artifact`/`invalid-artifact`/`unsupported`; no claim of build trust. |
| 4 | SBOM SPDX — acompanhar pacotes e relações | 4699-4779 | partial | `garbage_intel/supply_chain.py:341` `compare_sboms`, `:3590` `sbom_diff_text`, `:3383` `compare_boms`; `garbage_intel/monitoring.py:146,262,466` (generic saved-query monitoring only); `docs/implementation/BACKLOG_CLUSTERS.json:63505` | Point-in-time before/after diff exists, but no persisted baseline, schedule or change-follow flow for analyst-supplied SPDX packages/relations. |
| 5 | SBOM SPDX — classificar pacotes e relações | 4213-4293 | existing | `garbage_intel/supply_chain.py:607` `normalize_identifier`, `:677` `component_identifiers`, `:911` `check_license_policy`, `:972` `unknown_license_components`, `:1547` `classify_provenance`; `docs/W3_14A.md:28,31-33,39`; `tests/test_w3_14a.py` | Classifies purl/CPE/SWID identifiers, license policy/review/unclassified, provenance signed/unsigned/invalid/unverifiable. Unknown licenses never labelled "denied". |
| 6 | SBOM SPDX — comparar pacotes e relações | 4051-4131 | existing | `garbage_intel/supply_chain.py:341` `compare_sboms` (G-0654), `:3383` `compare_boms` (G-0694), `:2912` `compare_package_metadata` (G-0685), `:3590` `sbom_diff_text` (G-0699); `docs/W3_14A.md:23`, `docs/W3_14B.md:51,56`; `tests/test_w3_14a.py:226,243` | Added/removed/updated/unchanged with identity without version; readable PR diff; offline only. |
| 7 | SBOM SPDX — correlacionar pacotes e relações | 4132-4212 | existing | `garbage_intel/supply_chain.py:441` `build_dependency_graph` (SPDX `relationships` + `parent_bom_ref`, G-0655), `:759` `find_multi_identifier_components` (G-0661), `:1141` `associate_vex` (G-0665), `:1634` `compare_attestation_materials` (G-0673); `docs/W3_14A.md:24,30,34,42` | Correlates packages to declared relations, alias/duplicate candidates by name+version or shared digest, and VEX/attestation entries to SBOM components. Candidates are not fused. |
| 8 | SBOM SPDX — detectar alterações pacotes e relações | 4294-4374 | existing | `garbage_intel/supply_chain.py:341` `compare_sboms`, `:3590` `sbom_diff_text`, `:2710` `diff_lockfiles`; `docs/W3_14A.md:23`, `docs/W3_14B.md:38` | **duplicate-of #6** (SBOM SPDX comparar): change detection is the same compare/diff behaviour, exposed with added/removed/changed status. |
| 9 | SBOM SPDX — explicar pacotes e relações | 4375-4455 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:64120`; no match after searching `garbage_intel/supply_chain.py`, `garbage_intel/sbom.py`, `garbage_intel/reporting.py`, `docs/SBOM.md`, `docs/W3_14A.md`, `docs/W3_14B.md`; adjacent only: `component_identifiers` (`supply_chain.py:677`), `parse_license_expression` (`:813`), `explain_query` (`data_workbench.py:1105`, other domain) | No explanation/narrative generator turning SPDX packages and relationships into a human explanation with source-file references. |
| 10 | SBOM SPDX — exportar pacotes e relações | 4456-4536 | partial | `garbage_intel/sbom.py:119` `Component.as_dict`, `:163` `SbomDocument.as_dict`; `garbage_intel/supply_chain.py:1980` `_Record__w3_14b.as_dict`, `:3517` `filter_sbom_by_scope` (G-0697 "exporta SBOM filtrado"); no `export_*` writer after searching `garbage_intel/**`, `tools/**`; `docs/implementation/BACKLOG_CLUSTERS.json:64243` | Records are serializable and a filtered SBOM can be returned, but there is no export flow emitting the nine proposal formats with field provenance and original-file references. |
| 11 | SBOM SPDX — gerar relatório pacotes e relações | 4537-4617 | partial | `garbage_intel/supply_chain.py:911` `check_license_policy` (`LicensePolicyReport`), `:1003` `license_obligations`, `:3130` `report_components_without_verifiable_origin` (G-0689), `:3590` `sbom_diff_text`; `docs/W3_14B.md:47,53`; no consolidated SPDX report generator after searching `garbage_intel/reporting.py` (case reports only) | Component/license/origin reports exist, but no single SPDX package-and-relations report with per-field provenance and the requested output formats. |
| 12 | SBOM SPDX — indexar pacotes e relações | 4618-4698 | existing | `garbage_intel/supply_chain.py:3560` `build_component_index` (G-0698), `:222` `as_sbom_document`; `garbage_intel/sbom.py:808` `import_spdx_json` (preserves SPDXID); `docs/W3_14B.md:55`; `tests/test_w3_14b.py:378,381` | Deterministic local index of components and the projects that reuse them; SPDX identifiers kept distinct, deduplication by stable key. |
| 13 | SBOM SPDX — inventariar pacotes e relações | 3889-3969 | existing | `garbage_intel/sbom.py:808` `import_spdx_json`, `:838` `import_spdx_tag_value`, `:1021` `import_spdx_rdf`; `garbage_intel/supply_chain.py:441` `build_dependency_graph`, `:677` `component_identifiers`; `docs/SBOM.md:3-13,119-132`; `tests/test_sbom.py` | Three independent SPDX adapters produce the normalized component list; relationships recorded in `extra` and reconstructed as a graph; no network, no adapter cross-calls. |
| 14 | SBOM SPDX — validar pacotes e relações | 3970-4050 | existing | `garbage_intel/sbom.py:305` `_validate_schema`, `:262` `SPDX_JSON_SCHEMA`, `:284` `SPDX_TAG_VALUE_SCHEMA`, `:293` `SPDX_RDF_SCHEMA`, applied at `:808`/`:838`/`:1021`; `docs/SBOM.md:74-80,82-87`; `tests/test_sbom.py` | Declared local schemas for SPDX 2.2/2.3 in JSON, tag-value and RDF/XML; version, required fields and UTF-8/bytes checks; structured `ValidationError`. |
| 15 | SBOM SPDX — verificar integridade pacotes e relações | 4780-4860 | existing | `garbage_intel/supply_chain.py:718` `verify_component_hashes` (G-0660), `:222` `as_sbom_document` (accepts raw SPDX JSON), `:284` `_digest_status`; `docs/W3_14A.md:29`; `tests/test_w3_14a.py:348` | **duplicate-of #3** (SBOM CycloneDX verificar integridade): the same format-agnostic helper verifies SPDX package `checksums`/`PackageChecksum` against operator-supplied bytes. |
| 16 | STIX/TAXII — acompanhar bundles e collections | 46495-46575 | partial | `garbage_intel/modules/taxii.py:222` `pull` (incremental `added_after` at `:242`, stored `modified` at `:282`, `last_pull_at` at `:312`, `taxii_pulls` ledger at `:308`), `:191` `collections`, `:319` `list_objects`; `garbage_intel/modules/attack.py:252-257`; `garbage_intel/monitoring.py:357` (generic queries only); `docs/implementation/BACKLOG_CLUSTERS.json:64981` | TAXII incremental pulls and ATT&CK bundle refresh record version/digest over time, but there is no dedicated tracker/schedule that follows arbitrary STIX bundles or TAXII collections. |
| 17 | STIX/TAXII — classificar bundles e collections | 46009-46089 | partial | `garbage_intel/modules/taxii.py:191` `collections` (can_read/can_write), `:255` `by_type` counts, `:319` `list_objects` (`object_type` filter); `garbage_intel/cti_export.py:167` `classification_to_tlp`; `docs/CTI_EXPORT.md:29-45`; `docs/implementation/BACKLOG_CLUSTERS.json:65104` | Only collection metadata, STIX type counts/filters and export-time TLP classification; no general classifier of arbitrary STIX bundles/collections (e.g. confidence, TLP, marking, pattern scope on ingest). |
| 18 | STIX/TAXII — comparar bundles e collections | 45847-45927 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:65227`; no match after searching `garbage_intel/cti_export.py`, `garbage_intel/modules/taxii.py`, `garbage_intel/modules/attack.py`, `garbage_intel/compare.py`; `compare.py:79` compares saved search runs, not STIX; `sbom.py` comparators operate on SBOM, not STIX | No STIX bundle/collection diff or comparison (objects, relationships, versions, markings) exists; the two-query comparison in the README is a different feature. |
| 19 | STIX/TAXII — correlacionar bundles e collections | 45928-46008 | partial | `garbage_intel/cti_export.py:369-485` `build_stix` (relationship SDOs around `:418-463` linking indicators/SCOs/techniques/notes), `:167` TLP; `garbage_intel/modules/attack.py:99` `parse_bundle` (technique/tactic/group refs around `:206`); `garbage_intel/modules/taxii.py:385` `indicators_to_case` (observables into case for indicator correlation); `docs/implementation/BACKLOG_CLUSTERS.json:65350` | Export and ATT&CK parsing emit/link STIX relationships and pulled indicators can be correlated in a case, but there is no standalone correlation engine driven from arbitrary STIX bundles/collections. |

## Gaps

Capabilities below are `partial` or `planned`; the listed items are what is
missing for a complete, evidence-backed implementation. No external-tool or
licence research is required, and no capability was rejected for policy reasons.

### Planned (no real implementation)

- **#9 SBOM SPDX — explicar pacotes e relações (4375-4455).** Missing: a read-only
  explainer that turns parsed SPDX packages, SPDXIDs, licenses and relationships
  into a human explanation with per-field provenance and the original-file
  reference, emitted in the proposal formats. No match after searching
  `supply_chain.py`, `sbom.py`, `reporting.py`, `docs/SBOM.md`, `docs/W3_14A.md`
  and `docs/W3_14B.md`; `explain_query` (`data_workbench.py:1105`) and
  `_explain_change` (`cloud_posture.py:4011`) serve unrelated domains.
- **#18 STIX/TAXII — comparar bundles e collections (45847-45927).** Missing: a
  deterministic diff of two STIX bundles or TAXII collections (added/removed/
  changed objects and relationships, version/`modified` and TLP/marking changes,
  with provenance). No comparison function exists in `cti_export.py`,
  `modules/taxii.py`, `modules/attack.py` or `compare.py`.

### Partial (code exists, gaps remain)

- **#4 SBOM SPDX — acompanhar pacotes e relações (4699-4779).** `compare_sboms`
  (`supply_chain.py:341`) and `sbom_diff_text` (`:3590`) give point-in-time
  before/after diffs; `monitoring.py` schedules intel-connector searches only.
  Missing: a persisted baseline and scheduled follow/change-feed for
  analyst-supplied SPDX files.
- **#10 SBOM SPDX — exportar pacotes e relações (4456-4536).** `as_dict()`
  serializers and `filter_sbom_by_scope` (`supply_chain.py:3517`) exist. Missing:
  an export flow that writes the nine proposal formats (JSON Lines, CSV, JSON,
  HTML, SQLite, SARIF, Markdown, CycloneDX, STIX 2.1) with field provenance and
  the source-file reference.
- **#11 SBOM SPDX — gerar relatório pacotes e relações (4537-4617).**
  Component/license/origin/diff reports exist (`supply_chain.py:911,1003,3130,3590`),
  but `reporting.py` renders case reports only. Missing: one consolidated SPDX
  package-and-relations report with per-field provenance and the requested
  formats.
- **#16 STIX/TAXII — acompanhar bundles e collections (46495-46575).** TAXII
  `pull` supports `added_after`, records `modified`, `last_pull_at` and a
  `taxii_pulls` ledger (`taxii.py:222,242,282,308,312`); ATT&CK refresh records
  bundle version/digest (`attack.py:252-257`). Missing: a scheduled/generic
  tracker that follows arbitrary STIX bundles or TAXII collections and reports
  changes with provenance.
- **#17 STIX/TAXII — classificar bundles e collections (46009-46089).** Only
  collection metadata, STIX `by_type` counts/filters and export-time TLP labels
  exist (`taxii.py:191,255,319`; `cti_export.py:167`). Missing: a classifier for
  arbitrary STIX bundles/collections (object/marking/TLP/confidence/pattern
  scope) applied on ingest rather than only on export.
- **#19 STIX/TAXII — correlacionar bundles e collections (45928-46008).**
  `build_stix` emits relationship SDOs (`cti_export.py:418-463`), `parse_bundle`
  links ATT&CK refs (`attack.py:206`), and `indicators_to_case`
  (`taxii.py:385`) lets a case correlate pulled observables. Missing: a
  standalone correlation engine driven from the STIX bundle/collection itself.

### Duplicates (no additional work needed)

- **#8 detectar alterações pacotes e relações** is the same compare/diff
  behaviour as **#6 comparar pacotes e relações** (`compare_sboms` /
  `sbom_diff_text`, `supply_chain.py:341,3590`). Implement #6 only.
- **#15 verificar integridade pacotes e relações** is the same format-agnostic
  helper as **#3 verificar integridade componentes e dependências**
  (`verify_component_hashes`, `supply_chain.py:718`, via `as_sbom_document:222`).
  Implement #3 only.

### Status counts

- `existing`: 11 (#1, #2, #3, #5, #6, #7, #8, #12, #13, #14, #15)
- `partial`: 6 (#4, #10, #11, #16, #17, #19)
- `planned`: 2 (#9, #18)
- `rejected`: 0
- `needs_research`: 0

## Applied corrections

- SBOM SPDX — indexar pacotes e relações → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
