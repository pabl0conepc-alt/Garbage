# Stage 01 — backlog audit

- Generated: 2026-11-30T04:25:41+00:00
- Audit files processed: 39
- Capabilities classified: 732/732

## Status counts

(Fase A snapshot before the 20 verified debug corrections; see `FEATURE_STATUS.json` for the final counts.)

- existing: 181
- partial: 360
- planned: 148
- rejected: 0
- needs_research: 43

## Gap notes from audit agents

### agent-01-classification.md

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

### agent-02-classification.md

- **#1 gerar relatório (Windows):** parser dictionaries exist but no artifact report builder — need a dedicated report generator over `parse_prefetch`/`parse_amcache`/`parse_lnk` output.
- **#2 indexar (Windows):** no insertion of artifact parse results into FTS5 `search_index`; need an indexer and a query path.
- **#3 inventariar (Windows):** high-severity Prefetch offset bug fabricates paths/references (`docs/W4_AUDIT_02.md:30`); LNK tracker MachineID offset bug (`:32`); both need fixes plus realistic (non self-consistent) fixtures before status can be `existing`.
- **#4 validar (Windows):** validation reads the same wrong offsets, so it can "validate" fabricated data; needs version-aware documented offsets and validation of each entry's signature/size.
- **#5 verificar integridade (Windows):** no artifact-level integrity verification; only generic `verify_evidence` SHA-256 for uploaded files (`evidence.py:300`).
- **#6 acompanhar (banco):** no continuous tracking of schema/grants; one-shot `wal_report` only; no grants model.
- **#7 classificar (banco):** enumeration without classification; no grants data.
- **#8/#10 comparar / detectar alterações (banco):** schema-only snapshot diff; no grants comparison; #10 is a duplicate of #8 (same `_differences` behavior).
- **#9 correlacionar (banco):** no schema↔grants correlation — grants are not modeled at all.
- **#11 explicar (banco):** no interpretation layer over audit findings.
- **#12 exportar (banco):** snapshots are in-memory dicts only; no file/format export.
- **#13 gerar relatório (banco):** no report generator for schema-audit results.
- **#14 indexar (banco):** schema/grants audit output not indexed.
- **#15 inventariar (banco):** inventory covers SQLite schema/API fields only; no grants and no PostgreSQL/pgAudit support.
- **#16 validar (banco):** validation limited to curated table/index/field expectations; no grants validation; expectation map is manual and can drift.
- **#17 verificar integridade (banco):** no checksum/hash of schema or grants definitions; `PRAGMA integrity_check` elsewhere covers DB pages, not these objects.
- **#18 acompanhar (CI/CD):** no monitoring of workflows/pipelines over time; external linters not invoked.
- **#19 classificar (CI/CD):** only attribute-level classification (refs, permissions, finding severity); no whole-workflow/pipeline classification and no actionlint/zizmor integration.

Status counts: `partial` 7 (#3, #4, #8, #10, #15, #16, #19); `planned` 12
(#1, #2, #5, #6, #7, #9, #11, #12, #13, #14, #17, #18); `existing` 0;
`rejected` 0; `needs_research` 0.

### agent-03-classification.md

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

### agent-04-classification.md

Status counts: `existing` 4 (#1, #2, #17, #18); `partial` 10 (#3, #5, #6, #8,
#12, #13, #14, #15, #16, #19); `planned` 5 (#4, #7, #9, #10, #11);
`rejected` 0; `needs_research` 0. #8 is a duplicate of #6.

- **#3 verificar integridade features estáticas (partial)** — add a real integrity verdict for static-feature reports/samples (report hash chain or signature check) instead of the current hash-only/provenance recording with `verified: false` and caller-supplied trust policy.
- **#4 acompanhar blocos e assinaturas (planned)** — no implementation. Would need a watcher over block/signature inventories; `monitoring.py` schedules saved intel queries only.
- **#5 classificar blocos e assinaturas (partial)** — signature kinds are labelled (`embedded_scan.py:21-54`) but there is no classifier over carved blocks; GARBAGE never carves (`embedded_scan.py:3-4`).
- **#6 comparar blocos e assinaturas (partial)** — only acquisition block-map/digest comparison (`acquisition_ops.py:822`); no comparison of carving-tool outputs or signature sets.
- **#8 detectar alterações blocos e assinaturas (partial, duplicate-of #6)** — the same `compare_image_blocks` diff is reused; no dedicated change-summary flow for carving.
- **#7 correlacionar blocos e assinaturas (planned)** — no implementation; no function relates embedded signatures to blocks or across files.
- **#9 explicar blocos e assinaturas (planned)** — no implementation; only raw kind labels/detail strings, no reason-coded explanation layer.
- **#10 exportar blocos e assinaturas (planned)** — no implementation; results are in-memory dicts inside file-intelligence output, never written in the nine proposal formats.
- **#11 gerar relatório blocos e assinaturas (planned)** — no implementation; `reporting.py` has no carving section.
- **#12 indexar blocos e assinaturas (partial)** — offsets provide only a primitive positional list; need a persistent, bounded, provenance-preserving index keyed by block/signature.
- **#13 inventariar blocos e assinaturas (partial)** — signature hits and acquisition block maps are inventoried, but the "blocks" side is not carving output; core bulk_extractor/foremost-style extraction is deliberately absent.
- **#14 validar blocos e assinaturas (partial)** — magic/header-field checks exist, but completeness validation is explicitly refused (`file_intel.py:1661`) and there is no carved-block validation.
- **#15 verificar integridade blocos e assinaturas (partial)** — `verify_block_hashes` covers acquisition images only; no integrity check for signatures or carved blocks.
- **#16 acompanhar configuração de contas (partial)** — change sequences/baseline comparisons exist but no continuous tracking of account configuration; no live Prowler/ScoutSuite integration (offline exports only).
- **#19 correlacionar configuração de contas (partial)** — intra-account resource relations exist (`map_load_balancer_relations`, `find_orphan_resources`, `group_by_compartment`) but no cross-account or cross

### agent-05-classification.md

- **#3 AWS exportar / #15 Azure exportar (partial)** — `build_evidence_package` preserves original bytes with a SHA-256 manifest but produces no transformed deliverable. Missing: an offline flow that serialises cloud findings to JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown, CycloneDX and STIX 2.1 with field provenance and source-file references; generic renderers (`reporting.py`, `cti_export.py`, `sbom.py`) are not connected to `cloud_posture` results and export/build functions are blocked by `web/views-w3-infra.js:133`.
- **#4 AWS gerar relatório / #16 Azure gerar relatório (partial)** — Missing: a cloud-configuration report builder that selects sections, includes provenance lines, CIS mapping and custody/technique context, then renders through `reporting.py`. Today only per-function dicts, `map_cis_controls` and the synthetic `run_demo` summary exist.
- **#5 AWS indexar / #17 Azure indexar (partial)** — Missing: a persistent index of cloud configuration records keyed by provider/account/resource with stable field paths. `_flatten` supplies dotted paths only for in-memory comparison; FTS5 `search_index` excludes cloud data.
- **#8 AWS verificar integridade (partial)** — Missing: a dedicated integrity check that compares exported cloud configuration hashes against a prior manifest/baseline and reports tampering; current SHA-256 covers evidence-package copying and `validate_audit_export_completeness` covers completeness only.
- **#9 Azure acompanhar (partial)** — Missing: continuous tracking of Azure resources/identities across stored exports (scheduled re-import, state store, change notifications). Current support is ad-hoc `compare_*`/`query_audit_trail` calls; `monitoring.py` schedules network queries and has no cloud source.

### agent-06-classification.md

- **#1 Cloud Azure — verificar integridade recursos e identidades (partial):** Azure export readers exist (G-0421–G-0428) but there is no Azure-specific integrity/attestation rule set and no Steampipe integration. Missing: an offline integrity policy check over Azure identity/resource exports, tests, and a documented adapter decision (license/integration feasibility of Steampipe was not assessed offline).
- **#2 Cloud GCP — acompanhar IAM e recursos (partial):** no scheduled tracking of successive GCP IAM/resource exports. Missing: snapshot store, baseline selection and periodic diff wiring; `monitoring.py` handles connector queries only.
- **#3/#6 Cloud GCP — classificar / detectar alterações (existing, residual gaps):** classification is heuristic CIS mapping and change detection is diff-of-exports; no ScoutSuite rule catalogue or live change feed. Missing: optional ScoutSuite-format importer and tests if the external tool is adopted.
- **#5 Cloud GCP — correlacionar IAM e recursos (partial):** only declared-reference/provenance/region correlation. Missing: explicit join between IAM bindings and concrete resources (e.g., which roles grant access to which inventoried assets).
- **#7 Cloud GCP — explicar IAM e recursos (partial):** explanation is limited to `_explain_change` and provenance lines. Missing: a general explanation generator for IAM bindings/resources with provenance and limitations.
- **#8/#9 Cloud GCP — exportar / gerar relatório (partial):** evidence-package export and generic renderers exist, but no GCP-specific export format or report section. Missing: wired report/export endpoint that consumes `/api/w3/cloud/analyze` output (`garbage_intel/api.py:567`).
- **#10 Cloud GCP — indexar IAM e recursos (partial):** no persistent searchable index of cloud records; FTS5 covers cases/entities only (`garbage_intel/db.py:1111`). Missing: indexing of imported cloud exports with provenance.
- **#13 Cloud GCP — verificar integridade IAM e recursos (partial):** only byte-level SHA-256 evidence hashing. Missing: GCP-specific configuration-integrity rules and tests.
- **#14 Configuração segura — acompanhar baselines (partial):** no baseline tracking/scheduling. Missing: baseline snapshot store, change detection wiring and notification path.
- **#15 Configuração segura — classificar baselines (partial):** no OpenSCAP/XCCDF/OVAL support anywhere in the repo (no match in README.md, docs/, garbage_intel/, tools/, web/, tests/). Missing: XCCDF/OVAL result importer and classification rules with fixtures.
- **#17 Configuração segura — correlacionar baselines (partial):** no baseline correlation at all. Missing: adapter joining baselines to hosts/resources/findings; generic correlation in `README.md:60` is for case indicators.
- **#18 Configuração segura — detectar alterações baselines (partial):** drift detection only for AWS Config, patches, secrets, sysctl and PAM. Missing: OpenSCAP baseline snapshot diff and tests.
- **#19 Configuração segura — expli

### agent-07-classification.md

Planned (documented only in the backlog, no implementation found):

- **#1 Configuração segura — exportar baselines** — needs an offline exporter of analyst-supplied OpenSCAP baseline data with provenance; no reader exists for XCCDF/OVAL/SCAP at all.
- **#2 Configuração segura — gerar relatório baselines** — needs a baseline report renderer; generic case reporting (`reporting.py`/`report_sections.py`) is not applicable.
- **#3 Configuração segura — indexar baselines** — needs a deterministic index/search over baseline documents.
- **#4 Configuração segura — inventariar baselines** — needs an inventory/normalizer of OpenSCAP baseline files; `cloud_posture.load_config_report` covers AWS Config only.
- **#5 Configuração segura — validar baselines** — needs structural validation of OpenSCAP baselines; `code_iac_audit.validate_baseline` validates code-finding baselines (different object/schema).
- **#6 Configuração segura — verificar integridade baselines** — needs digest/hash verification of baseline documents; existing integrity helpers cover case evidence/BagIt only.
- **#7 Containers OCI — acompanhar manifestos e camadas** — needs a monitor/diff over successive OCI manifest/layer exports; generic `monitoring.py` has no OCI source.
- **#8 Containers OCI — classificar manifestos e camadas** — needs a classifier of manifest/layer types; existing classifiers target RBAC/tags/provenance, not layers.
- **#12 Containers OCI — explicar manifestos e camadas** — needs human-readable explanation of manifest/layer structure and findings.
- **#13 Containers OCI — exportar manifestos e camadas** — needs an OCI manifest/layer export; `oci_inventory` only reads and hashes supplied bytes.
- **#15 Containers OCI — indexar manifestos e camadas** — needs a searchable index keyed by digest/tag/layer; only an incidental per-layer index field and `image_inventory.by_tag` exist.
- **#19 DAST — acompanhar respostas HTTP** — needs an offline reader/tracker for ZAP-exported HTTP responses (messages, status, headers, timing); no DAST/ZAP module exists. PCAP HTTP analysis and single-response fingerprinting are adjacent but not substitutes.

Partial (code exists, notable gaps):

- **#10 Containers OCI — correlacionar manifestos e camadas** — `validate_manifest(blobs=...)` and `compare_digests` correlate one manifest with supplied blobs/inventory; missing cross-manifest/layer correlation over a set of manifests.
- **#11 Containers OCI — detectar alterações manifestos e camadas** — `compare_digests` lists missing/extra digests; missing explicit two-snapshot comparison and a `changed` verdict for manifests/layers.

No `rejected` or `needs_research` statuses: all capabilities in this slice are defensive, offline analyses of operator-supplied data (no people search/profiling, unauthorized access, exploitation, stealth collection or credential theft), and the reference tools (OpenSCAP, Dive/Trivy/Grype, OWASP ZAP) are known open-source projects whose availability/licensing is not in

### agent-08-classification.md

- **#1 Classificar respostas HTTP (partial)** — the existing `detect_technologies` /
  `classify_flows` must be wrapped in an offline DAST flow that ingests analyst-supplied
  HTTP response artifacts, emits a classification taxonomy with per-field provenance and
  source-file reference, and serializes to the nine proposal formats. No OWASP ZAP engine
  is required; inspiration only.
- **#2 Comparar respostas HTTP (planned)** — no implementation. Need a bounded, offline
  before/after diff of captured HTTP messages (status, headers, body hash/length) with a
  stable key and change summary. Do **not** reuse `compare.py:79` (person correlation).
- **#3 Correlacionar respostas HTTP (planned)** — no implementation. Need correlation of
  HTTP responses across captures/flows (shared header sets, hashes, endpoints) with
  source references; generic `correlate_indicators` would need an HTTP-response adapter.
- **#4 Detectar alterações respostas HTTP (partial)** — visible-text hashing and monitor
  diffs exist; add a diff over analyst-supplied HTTP response artifacts, reusing
  `monitoring.py` scheduling/diff primitives and the "comparação antes/depois" modifier.
- **#5 Explicar respostas HTTP (partial)** — promote the evidence fields from
  `analyse_headers` / `detect_technologies` / `http_header_analysis` into a dedicated
  explain operation with stable reason codes.
- **#6 Exportar respostas HTTP (partial)** — add an explicit HTTP-response export
  artifact (JSON Lines, CSV, JSON, HTML, Markdown, SQLite, SARIF, STIX 2.1, CycloneDX)
  with per-field provenance; generic `reporting.py`/`evidence_export.py` are not enough.
- **#7 Gerar relatório respostas HTTP (partial)** — add an HTTP-response section selector
  to `reporting.py` / `report_sections.py`.
- **#8 Indexar respostas HTTP (planned)** — no index. Add a bounded FTS5/keyword index of
  HTTP response messages keyed by flow/status/hash and a query path; current
  `search_index` only covers cases/entities/sources/evidence.
- **#9 Inventariar respostas HTTP (partial)** — parser/capture exist; add deterministic
  dedup, stable keys, per-field provenance and the nine output formats.
- **#10 Validar respostas HTTP (partial)** — add an HTTP-response schema validator with
  per-record errors over supplied captures, beyond Content-Length checks and generic
  `validation.py`.
- **#11 Verificar integridade respostas HTTP (partial)** — add an HTTP-response-level
  integrity verdict (field/body hashes vs. recorded headers, before/after proof); generic
  evidence SHA-256 and custody cover only the saved file.
- **#12 Acompanhar consultas e respostas DNS (partial)** — add a DNS watcher over saved
  captures or declared authorized sources with scheduled diffs; current monitors track
  saved intel queries only.
- **#13 Classificar consultas e respostas DNS (partial)** — `dns_messages` labels wire
  fields only; add a classification taxonomy, per-field provenance and proposal formats.
- **#14 Comparar consultas e res

### agent-09-classification.md

1. **Dependências — explicar (ids 2431-2511, #10, planned):** no explanation/narrative generator exists for lockfiles or manifests. Missing a read-only flow that turns parsed dependencies, scopes and provenance into a human explanation with source-file references and the requested output formats. No match after searching `garbage_intel/supply_chain.py`, `garbage_intel/sbom.py`, `garbage_intel/reporting.py`, `docs/W3_14B.md`, `docs/SBOM.md`.
2. **Dependências — correlacionar (ids 2188-2268, #8, planned):** no function correlates manifest declarations with lockfile resolutions. Missing declared↔resolved dependency matching with per-field provenance. Adjacent helpers (`associate_vex` at `supply_chain.py:1141`, `compare_attestation_materials` at `:1634`) operate on different objects and do not close this gap.
3. **DNS — validar (ids 40906-40986, #3, partial) and Dependências — verificar integridade (ids 2836-2916, #16, partial):** validation/integrity behaviour is embedded rather than reported. `_parse_dns` (`network_packets.py:953`) silently drops malformed DNS packets; `verify_component_hashes` (`supply_chain.py:718`) checks SBOM component bytes but nothing verifies the lockfile/manifest file itself. Missing dedicated validation/integrity reports with per-record errors, field provenance and source-file references.
4. **Dependências — exportar (ids 2512-2592, #11, partial) and gerar relatório (ids 2593-2673, #12, partial):** `as_dict()` mixins (`supply_chain.py:1980`, `sbom.py:119`) and component/license reports (`supply_chain.py:3130,911,1003`) exist, but there is no consolidated export/report flow that emits JSON Lines/CSV/SARIF/HTML with field provenance and original-file references for lockfiles and manifests.
5. **Acompanhar (Dependências #5, Disco #17, both partial):** no persisted baseline or scheduled follow for analyst-supplied local files. `diff_lockfiles` (`supply_chain.py:2710`) and the acquisition checklists (`acquisition_workflow.py:1450-1522`) are point-in-time only; `monitoring.py` tracks intel-connector queries, not local artefacts.

## Duplicate notes

- #2 (DNS inventariar) is a duplicate of #1 (DNS indexar) — both use `dns_messages` (`network_packets.py:1061`).
- #9 (Dependências detectar alterações) is a duplicate of #7 (Dependências comparar) — both use `diff_lockfiles` (`supply_chain.py:2710`); #7 also exposes `compare_sboms`/`compare_package_metadata`.

### agent-10-classification.md

Capabilities left at `partial` (no `planned`, `rejected` or `needs_research` in this slice):

1. **Disco — correlacionar imagens e partições (#1).** Missing: a general correlation flow over multiple images/partitions that links them by shared, provenance-tagged fields and emits JSON/CSV with source-file references. Present: `detect_fusion_drive` (APFS container + component partitions), `compare_image_blocks` (identical blocks), generic `correlate_indicators`.
2. **Disco — indexar imagens e partições (#6).** Missing: index entries for partition entries, GPT/MBR details, block hashes and E01/AFF4 metadata. The FTS5/LIKE index (`db.py:1092-1097`) only covers case-level evidence/file metadata (name, format, hash, media type).
3. **Documentos — acompanhar (#10).** Missing: monitoring of a supplied document file for changes. Present: scheduled multi-source query monitors and daily re-hash of stored evidence; captured-URL visible-text hash is URL-only.
4. **Documentos — comparar (#12).** Missing: a two-document diff for PDF/OOXML/OLE/RTF with per-field provenance. Present: intra-PDF revision/XMP-vs-Info diffs (`pdf_revisions.diff_revisions`, `pdf_metadata_compare`) and `ooxml_revisions`.
5. **Documentos — correlacionar (#13).** Missing: document-to-document correlation and provenance on extracted indicators. Generic `correlate_indicators` requires `source_observation_id`, which `file_intel` indicators lack by default.
6. **Documentos — exportar (#16).** Missing: a dedicated document export with per-field provenance and JSON Lines/CSV output. Present: `document_text.extract` text, `pdf_object_tree_text`, and byte-for-byte evidence export via `tools/evidence_export.py`.
7. **Documentos — gerar relatório (#17).** Missing: a document-specific report renderer. Present: generic case report renderers (HTML/MD/JSON/CSV) that include file-analysis counts but not per-field document findings.
8. **Documentos — indexar (#18).** Missing: indexing of extracted document text and structural findings in `file_analyses.analysis_json`; only evidence/file metadata is indexed by FTS5.

Cross-cutting limitation (not a status change): E01/AFF4 readers are metadata/component validators only and do not decompress image data (`docs/ACQUISITION.md:23-25,142-144`); the named external tools (Sleuth Kit/Autopsy, Tika, oletools) are intentionally not integrated (`docs/SNIPER.md:328,331`).

### agent-11-classification.md

- **#2 Verificar integridade PDF/OOXML/OLE/RTF (partial)** — add a unified integrity operation over the four formats with an explicit verdict: PDF xref/ByteRange checks and ZIP CRC issues already exist, but OLE and RTF have only structural parsers and no declared-digest or checksum comparison; cryptographic verification is explicitly out of scope (`document_containers.py:1294`).
- **#3 Acompanhar EML/MIME/cabeçalhos (partial)** — no saved-query watcher or timeline that follows messages/headers across captures; only Received-hop chronology (`email_analysis.py:60`) and duplicate grouping (`mailboxes.py:409`) exist.
- **#6 Correlacionar EML/MIME/cabeçalhos (partial)** — no general cross-message/artifact correlation flow with per-field provenance; only domain-alignment checks inside `analyse` (`email_analysis.py:224-241`) and Message-ID/body grouping (`mailboxes.py:409`). Keep person-level correlation out of scope.
- **#7 Detectar alterações EML/MIME/cabeçalhos (partial)** — no before/after diff or change summary for two message versions; only static anomaly and encoding checks (`mailboxes.py:271,330`) and a time-travel hint (`email_analysis.py:242`).
- **#8 Explicar EML/MIME/cabeçalhos (partial)** — no standalone explain operation with stable reason codes; explanations are fixed flag messages embedded in `analyse` (`email_analysis.py:218-248`).
- **#9 Exportar EML/MIME/cabeçalhos (partial)** — only raw JSON is returned by `/api/intelligence/email` (`api.py:1986`); the nine backlog formats (JSON Lines, CSV, HTML, SQLite, SARIF, Markdown, STIX, CycloneDX) are not produced from email analyses.
- **#10 Gerar relatório EML/MIME/cabeçalhos (partial)** — no email section or report builder; `reporting.py` renderers are wired only to investigation reports (`api.py:1339-1380`).
- **#11 Indexar EML/MIME/cabeçalhos (partial)** — FTS5 search covers only file name/format/SHA-256 of stored `file_analyses` (`db.py:1091-1098`); headers, hops, links and bodies of email analyses are not searchable and no stable email dedup key exists.
- **#15 Acompanhar funções e estruturas (partial)** — xref following (`reverse_static.py:531`) and two-map comparison (`reverse_static.py:638`) exist, but there is no persistent watcher/timeline that tracks functions and structures across successive builds.

### agent-12-classification.md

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

Top 3 gaps: (

### agent-13-classification.md

Partial / planned capabilities and what is missing:

- **1 Firmware — acompanhar** (planned): no tracking of firmware partition/string state over time; only generic connector monitors (`garbage_intel/monitoring.py:146,262`).
- **2 Firmware — classificar** (partial): classifiers are separate GUID/kind/string heuristics; need a firmware-specific classifier covering partitions and strings in one result with provenance.
- **3 Firmware — comparar** (partial): only firmware *versions* from exported inventories are compared; need layout/string diff for two firmware images.
- **4 Firmware — correlacionar** (planned): no code links partition offsets to strings found inside them.
- **5 Firmware — detectar alterações** (partial): no before/after diff of firmware partitions or string sets (only version changes / generic monitor signatures).
- **6 Firmware — explicar** (planned): no narrative/explain entry point for firmware partitions and strings.
- **7 Firmware — exportar** (partial): only generic renderers; need firmware-specific export (JSON Lines, SQLite, SARIF, STIX variants) with per-field provenance.
- **8 Firmware — gerar relatório** (partial): generic report templates only; no firmware partition/string report section.
- **9 Firmware — indexar** (partial): string indexing (`reverse_static.py:3829`) and signature offsets (`embedded_scan.py:248`) are separate; need a combined firmware index.
- **10 Firmware — inventariar** (partial): `file_intel.analyze_bytes` lists embedded signatures and strings with offsets, but does not carve/parse firmware partitions, is not firmware-specific, and has no per-field provenance/JSON-Lines flow.
- **11 Firmware — validar** (partial): MBR/GPT disk validation only; missing firmware partition (UBI/SquashFS/etc.) and string validation.
- **12 Firmware — verificar integridade** (partial): GPT CRC32 and whole-file hashes exist; missing integrity verification scoped to firmware partitions and their strings.
- **18 Gestão de vulnerabilidades — explicar** (partial): explanations are fragmentary fields of other operations; missing a unified "explain findings and exceptions" flow with explicit provenance and limitations.

No capability in this slice was marked `rejected` or `needs_research`: both nouns are benign local analysis (firmware images and vulnerability findings/exceptions), and the proposals are explicitly "inspired by" Binwalk/DefectDojo documented capabilities rather than requiring those external tools, so no external licence/availability question blocks classification. No two capabilities in this slice are behaviourally identical; no duplicates were found (the 12 firmware and 7 vulnerability rows are distinct verb/noun pairs).

### agent-14-classification.md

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
- #17 `0892-0972` verifica

### agent-15-classification.md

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
dictionaries (or CSV/Parquet/JSON packages) and non

### agent-16-classification.md

- **IDS — validar alertas e eventos (partial):** no dedicated alert/event validator. Existing import functions only reject missing `signature_id` and warn on missing revision/timestamp (`detection_lifecycle.py:3226`) and count skipped JSONL lines (`capture_review.py:756`). Missing: schema/field-consistency validation with per-record error output for both Suricata EVE and imported IDS alerts.
- **IDS — verificar integridade alertas e eventos (partial):** file-level hashing exists (`capture_review.py:1534` `provenance_hashes`, `detection_lifecycle.py:2493` `verify_detection_package`), but there is no verifier over alert/event records themselves (no hash chain, no declared-vs-observed provenance check per alert).
- **IaC — acompanhar (partial):** `iac_drift_map` (`iac_code_audit.py:1342`) is snapshot-only and generic monitors (`monitoring.py:146/262/466`) are not wired to Terraform/K8s sources. Missing: continuous/scheduled IaC tracking with history and notifications.
- **IaC — correlacionar (partial):** only Kubernetes-side correlation exists (`k8s_audit.py:3097` `correlate_metrics_events`, `:2894` `service_dependencies`). Missing: Terraform-specific and Terraform↔Kubernetes cross-resource correlation.
- **IaC — explicar (planned):** no explain function anywhere in the IaC modules (only SQL `explain_query` at `data_workbench.py:1105`). `summarize_terraform_plan` and `security_pr_view` are adjacent summaries, not explanations of configuration semantics. Missing: an `explain_*` operation with field-level provenance for Terraform blocks and K8s manifests.
- **IaC — exportar (partial):** only `export_secret_findings` (`iac_code_audit.py:1430`). Missing: general export of Terraform/K8s YAML configurations or analysis envelopes in the backlog's output formats (JSON Lines, CSV, JSON, HTML, SQLite, etc.).
- **IaC — indexar (partial):** only in-memory `address` keys (`code_iac_audit.py:1289`) and identities (`k8s_audit.py:488`). Missing: a persistent/searchable index of IaC resources keyed by address/apiVersion/kind/name/namespace.
- **IaC — verificar integridade (partial):** SHA-256 drift visibility via `iac_drift_map` (`iac_code_audit.py:1342`) but no trust anchor. Missing: signed-manifest / hash-chain verification and integrity baselines tied to a declared source for IaC files.
- **Integridade Git — acompanhar/classificar/comparar/correlacionar (all planned):** no reader of `.git` objects, refs or pack files exists anywhere in the repo (`parse_git_log` at `local_app_artifacts.py:531` only reconstructs reflog operations and discards authors; `parse_git_diff` at `iac_code_audit.py:1996` only parses text diffs). Missing: an offline stdlib git-internals module (loose object decode, ref enumeration/resolution, pack index parsing, object/ref/pack inventory, classification, comparison, correlation and fsck-style integrity reporting) with tests and a doc, respecting the no-network/no-execution policy.

### agent-17-classification.md

All 19 capabilities are `planned`: the only repository evidence is the proposal backlog
(`docs/implementation/BACKLOG_ANALYSIS.md:1-10`, `BACKLOG_CLUSTERS.json`,
`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`). Missing work, by capability:

**Integridade Git (8 capabilities — no domain code at all)**
- #1 `1378-1458` detectar alterações — need an fsck-derived snapshot diff (objects/refs/packs) with before/after provenance.
- #2 `1459-1539` explicar — need reason codes/explanations for each object, ref and pack finding.
- #3 `1540-1620` exportar — need a domain-specific exporter in the nine proposal formats; generic `reporting.py` is insufficient without source records.
- #4 `1621-1701` gerar relatório — need a git-integrity report section and API/UI route.
- #5 `1702-1782` indexar — need an index keyed by OID/ref/pack with bounded, provenance-preserving storage.
- #6 `0973-1053` inventariar — first need a read-only importer for loose objects, `packed-refs` and packfiles; no such parser exists.
- #7 `1054-1134` validar — need a validator with per-record errors for object/ref/pack structure.
- #8 `1864-1944` verificar integridade — need an fsck-equivalent integrity verdict; hash-chained evidence custody is a different object.

**Inventário de serviços (11 capabilities — no Nmap XML parser at all)**
- #9 `43579-43659` acompanhar — need a watcher/diff flow over stored discovery runs (not saved queries).
- #10 `43093-43173` classificar — need a taxonomy for hosts, ports, states and services.
- #11 `42931-43011` comparar — need deterministic comparison of two discovery result sets.
- #12 `43012-43092` correlacionar — need host↔port↔service correlation with declared scope (services only, never people).
- #13 `43174-43254` detectar alterações — need change detection across runs with ignored volatile fields.
- #14 `43255-43335` explicar — need explanatory notes tied to source XML fields.
- #15 `43336-43416` exportar — need domain export in the nine formats.
- #16 `43417-43497` gerar relatório — need a discovery-inventory report section/route.
- #17 `43498-43578` indexar — need a host/port/service index.
- #18 `42769-42849` inventariar — first need a bounded stdlib Nmap XML reader with per-field provenance and stable dedup keys; `import_service_inventory` (SaaSBOM) is not a substitute.
- #19 `42850-42930` validar — need Nmap-XML schema validation with per-record errors.

**Cross-cutting gap**
Both families need a module-registry entry, API route, UI view and tests before any of the
nine output formats (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown, CycloneDX, STIX)
can be reached. Both must stay offline, bounded and limited to operator-supplied or
explicitly authorized data; third-party active scanning must remain behind
`intel.allow_target_contact` (`docs/CATALOGO_FERRAMENTAS.md:46`).

### agent-18-classification.md

- **#1 Nmap discovery-result integrity** (`planned`): no Nmap XML parser and no integrity verification of discovery exports. Missing: stdlib XML reader for `<nmaprun>` hosts/ports/services, per-field provenance and source-file reference, digest/checksum verification of the export, deduplication with stable keys, bounded input, and JSONL/CSV/JSON/HTML/SQLite/SARIF/CycloneDX/STIX renderers. Generic integrity helpers (`evidence.py:300`, `custody.py:74`) are not wired to scan results.
- **#2 acompanhar hosts (endpoint)** (`partial`): no timeline of osquery/Fleet host states. Missing: snapshot ingestion keyed by host with UTC timestamps, persisted history and a diff/alert workflow; `monitoring.py` schedules connector queries only.
- **#3 classificar hosts** (`partial`): missing an osquery/Fleet host classifier (role, OS, criticality) with declared rules and evidence; only macOS artifact classification exists.
- **#4 comparar hosts** (`partial`): missing field-level diff of two host snapshots with added/removed/changed fields and stable host keys.
- **#5 correlacionar hosts** (`planned`): no host/inventory correlation engine at all. Missing: analyst-declared correlation keys (host <-> inventory record), evidence for each edge, and an explicit "not an identification/attribution" label. Person correlation stays refused (`README.md:56-59`).
- **#6 detectar alterações hosts** (`partial`): missing before/after change summary over osquery/Fleet inventories; existing compare functions are for macOS artifacts, filesystem trees and generic schemas.
- **#7 explicar hosts** (`planned`): no host explanation facility. Missing: a function that renders one host/inventory record with the source field references, collection basis and what is *not* known.
- **#8 exportar hosts** (`partial`): missing an adapter from parsed host inventory to the nine output formats; generic rendering exists but no host record producer.
- **#9 gerar relatório hosts** (`partial`): missing a host-inventory report section and methodology text; `reporting.py` is case/evidence oriented.
- **#10 indexar hosts** (`partial`): missing host records in the FTS5/searchable workspace and a host-specific prefix index; `global_search` covers cases, entities, sources, evidence, observations and file analyses only.
- **#11 inventariar hosts** (`partial`): missing an osquery/Fleet snapshot parser and a unified host inventory; current coverage is MDM macOS devices plus per-OS artifact parsers.
- **#12 validar hosts** (`partial`): missing osquery/Fleet table-schema validation with per-record errors and declared limits; generic `validation.py` helpers exist but no schema definition.
- **#13 integridade hosts** (`partial`): missing digest/provenance verification of host inventory exports and of individual fields; generic evidence integrity is for uploaded evidence files.
- **#14 acompanhar objetos/RBAC** (`partial`): missing a scheduled or workflow-level follow-up view over exported Kubernetes audit logs; only 

### agent-19-classification.md

- **#1 Kubernetes — exportar objetos e RBAC** (`partial`): missing a dedicated exporter from parsed manifests/RBAC snapshots to the nine proposal formats with per-field provenance and source-file references. Missing: public `export_k8s_objects`/`export_rbac` adapter, stable dedup keys, bounded JSONL/CSV/JSON/HTML/SQLite/STIX/CycloneDX renderers. Only `parse_manifests`, `_rbac_snapshot` and generic renderers exist.
- **#3 Kubernetes — indexar objetos e RBAC** (`partial`): `_rbac_index` and `_metrics_index` are private and narrow. Missing: a public K8s object/RBAC index keyed by kind/namespace/name/apiVersion, persisted or searchable through the workspace, with stable keys and dedup.
- **#4 Kubernetes — inventariar objetos e RBAC** (`partial`): existing inventories cover only Argo apps, TLS secrets, CRDs and images. Missing: a unified inventory of all exported object kinds plus Roles/ClusterRoles/Bindings, with provenance per field and "not collected" reporting (the `collection_checklist` at `garbage_intel/k8s_audit.py:3199` is a checklist, not an inventory).
- **#6 Kubernetes — verificar integridade objetos e RBAC** (`partial`): no digest/signature verification of exported objects or RBAC objects. Missing: canonical hashing of each object/RBAC snapshot, declared-vs-computed digest comparison, tamper/missing-field reporting, and reuse of `custody`/`verify_evidence` provenance chain. Only image digest pinning (`find_unpinned_images`) and generic evidence integrity exist.
- **#7 Licenças — acompanhar declarações e textos** (`partial`): generic `monitoring.py` schedules saved connector queries, not licence texts. Missing: snapshot history of declaration sets and LICENSE/NOTICE files keyed by path, UTC timestamps, appeared/disappeared diff and alerts, with per-field provenance.
- **#9 Licenças — comparar declarações e textos** (`partial`): `compare_sboms` compares component `licenses` fields and `compare_package_metadata` compares licence metadata, but no text-level comparison. Missing: side-by-side diff of two licence texts (SPDX-ID sets, normalized wording, sha256 change) tied to the compared declarations.
- **#10 Licenças — correlacionar declarações e textos** (`planned`): no linkage at all. Missing: analyst-declared correlation between a component's declared licence and the LICENSE/NOTICE file(s) found in a supplied directory, with evidence per edge and explicit "unmatched" outcomes; must stay limited to licence material (never people).
- **#11 Licenças — detectar alterações declarações e textos** (`partial`): SBOM/dependency diffs detect declaration changes. Missing: a before/after change summary dedicated to licence declarations and notice texts, including stable keys and provenance to the source file of each version.
- **#13 Licenças — exportar declarações e textos** (`partial`): SBOM scope filtering carries license fields and generic renderers serialize reports. Missing: dedicated export of declarations plus notice texts into JSONL/CSV/JSON/HTM

### agent-20-classification.md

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
- **#19 Gerar relatório MISP eventos/taxonomias (par

### agent-21-classification.md

### MISP (tool reference: PyMISP)
Only case→MISP event push, IOC value lookup, server version check and an
outbound-event payload validator exist (`garbage_intel/cti_platforms.py`,
`garbage_intel/cti_export.py`, `README.md:44`). Bulk MISP-event import is
explicitly not delivered (`docs/ROADMAP.md:70-72`). No PyMISP adapter or
taxonomy model is vendored, so availability/licence must be researched offline.

- **#1 indexar** — a local MISP event/taxonomy index and PyMISP-backed ingestion;
  today only remote `restSearch` lookups by IOC value.
- **#2 inventariar** — an event/taxonomy inventory; push history and `getVersion`
  are not inventories.
- **#4 verificar integridade** — hash/signature verification for MISP events and
  taxonomies; no such check exists.
- **#3 validar (partial)** — extend `_validate_misp_event` to arbitrary imported
  events and add taxonomy validation.

### Memória (tool reference: Volatility 3)
No Volatility 3 integration, plugin runner, symbol/profile handling or RAM image
parser exists anywhere in the repo. The only dump-aware code is metadata-only
core-dump/paging handling (`garbage_intel/unix_artifacts_ext.py:1153-1332`,
`garbage_intel/windows_artifacts_advanced.py:765-815`) and a volatile acquisition
checklist (`garbage_intel/ir_dossier.py:702`). Volatility 3 availability/licence
must be researched; if unavailable, all remaining work must stay offline against
analyst-supplied dumps.

- **#5 acompanhar**, **#13 indexar** — no dump tracker or dump index.
- **#7 comparar**, **#9 detectar alterações** — no dump-to-dump diff or change
  detection; existing `compare_image_blocks` is disk-image only.
- **#8 correlacionar** — no dump correlation engine (of dumps, not people).
- **#10 explicar** — no interpretation of dump contents; `build_crash_debug_plan`
  only schedules an external debugger.
- **#6 classificar (partial)** — extend to RAM images and Volatility profiles.
- **#11 exportar (partial)** — export Volatility-derived artefacts and the
  backlog's JSON Lines/CSV/SARIF variants, not just `ArtifactReport.to_dict()`.
- **#12 gerar relatório (partial)** — a real memory-analysis report renderer.
- **#14 inventariar (partial)** — inventory memory images beyond core dumps.
- **#15 validar (partial)** — validate RAM image formats, not only core magic.
- **#16 verificar integridade (partial)** — bind dump hashes to a manifest or
  signature, not just compute SHA-256.

### Metadados de rede (tool reference: Zeek)
Zeek logs are parsed natively as TSV (`garbage_intel/capture_review.py:631-731`),
so no external tool research is needed. All three capabilities have adjacent
code but none is complete for Zeek logs.

- **#17 acompanhar** — no continuous tracking of imported Zeek log batches or
  state over time; only one-shot import and packet timestamp reports.
- **#18 classificar** — no classifier over imported Zeek records by protocol
  taxonomy/confidence (only `#fields` type detection and packet-flow classes).
- **#19 comparar**

### agent-22-classification.md

**Status counts:** existing 4 (#1, #3, #4, #9), partial 14 (#2, #5, #6, #7, #8, #11–#19),
planned 1 (#10), needs_research 0, rejected 0, duplicates 0. The network domain is largely
delivered by the W3-11C offline module; the media domain has only basic EXIF extraction.

Top gaps:

1. **No media XMP/IPTC support and no ExifTool/MediaInfo adapter** — affects all ten media
   capabilities. The only parser is `garbage_intel/modules/exif.py:221` (EXIF only); no `.py`
   calls ExifTool or MediaInfo; PDF XMP at `document_containers.py:1580` is not media. The
   registry says `media-forensics` is `planned`/`0.0.0` (`db.py:416-419`) and the roadmap lists
   XMP/IPTC as not delivered (`docs/ROADMAP.md:88-89`); the improvement is only sketched in
   `docs/PLANO_OSINT_CSINT.md:109`.
2. **No media-metadata verb flows** — #10 (acompanhar) has no watcher at all; #11–#19 have only
   single-file EXIF parsing, a GPS map correlation, a display card and generic report/export/
   FTS infrastructure. Missing: cross-file inventory with provenance/dedup, EXIF/XMP/IPTC
   schema validation with per-record errors, before/after change detection, a dedicated explain
   layer, and metadata-specific index/report/export selectors.
3. **Network output-variant and persistence gaps** — although the core verbs are tested, none
   of the nine proposal formats (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown,
   CycloneDX, STIX 2.1) is wired end-to-end to protocol-log results: `export_flow_metadata`
   covers only CSV/JSON/Parquet for flows and is absent from `api.py:571`; no per-record schema
   validator (#2), protocol-log report section (#7) or protocol-log index (#8) exists.

Per-capability gaps not already covered above:

- **#2 Validar** — add a Zeek-log schema validator returning per-record error codes and source
  line references, beyond `max_records`/`log_type` checks and skipped-field counting.
- **#5 Explicar** — aggregate the scattered `limitations` fields into a single explain result
  with stable reason codes for protocol logs.
- **#6 Exportar** — expose Zeek log records (not only flows) as CSV/JSON/JSON Lines and add the
  operation to the API/UI allowlist; keep the existing local-path guard.
- **#7 Gerar relatório** — add a protocol-log section to `reporting.py` that renders
  `protocol_coverage`/`timestamp_report`/`compare_captures` results in HTML/Markdown/etc.
- **#8 Indexar** — define a bounded index key for protocol-log records; FTS5 currently indexes
  file analyses by `format`/`sha256`/`media_type` only (`db.py:1091-1098`).
- **#11 Classificar** — generalize the single `exif-gps` lead into an EXIF/XMP/IPTC taxonomy;
  **#12 Comparar** — extend PDF-only XMP comparison to media files; **#13 Correlacionar** —
  add cross-record metadata correlation beyond GEOINT points; **#14 Detectar alterações** —
  add media metadata edit detection (planned at `PLANO_OSINT_CSINT.md:109`);
  **#15 Explicar** — add stable reason codes; **#16 Exportar** and **#17 Gerar rela

### agent-23-classification.md

- **#1 Mídia — validar EXIF/XMP/IPTC (partial):** EXIF validation is solid and tested, but XMP is only compared against the PDF Info dictionary (`document_containers.py:1581`) and IPTC has no parser at all. Missing: XMP/IPTC field parsers and a unified validate entry point over all three metadata standards (the `docs/PLANO_OSINT_CSINT.md:109` plan calls for "EXIF/XMP/IPTC completos").
- **#2 Mídia — verificar integridade EXIF/XMP/IPTC (planned):** missing any hash/signature/consistency verification of metadata fields; only a plan for edit detection via metadata inconsistency exists (`docs/PLANO_OSINT_CSINT.md:109`).
- **#3–#14 OCR — 12 page-image verbs (planned):** the module registry keeps `media-forensics` at `planned`/`0.0.0` (`garbage_intel/db.py:415-422`) and `docs/DEVELOPMENT_STATUS.md:65` lists OCR as not implemented; `docs/AUDITORIA_PLATAFORMA.md:35` confirms "Falta: OCR". The only real code is OCR text extraction (`garbage_intel/modules/document_text.py:428-575`, optional Tesseract + pdftoppm, tested in `tests/test_document_text.py:98`), which is not any of the 12 requested behaviors. Missing: a page-image store plus track/classify/compare/correlate/change-detect/explain/export/report/index/inventory/validate/integrity flows over it. Tangential code that must not be mistaken for these: generic pHash/dHash similarity (`file_intel.py:1888`), FTS5 search (`README.md:49`), `.txt` text download (`web/views-file.js:267`), generic reporting (`reporting.py`) and saved-query monitoring (`monitoring.py`).
- **#15 Observabilidade — acompanhar logs e métricas (partial):** missing continuous/unified tracking; present pieces are a standalone CLI log viewer (`tools/log_viewer.py`), opt-in count-only local telemetry (`privacy_governance.py:791`) and the app activity log (`db.py:1595`). No OpenTelemetry/Loki collector or exporter.
- **#16 Observabilidade — classificar logs e métricas (partial):** missing unified classification; only log level/component parsing (`tools/log_viewer.py:238`) and fixed metric feature/outcome categories (`privacy_governance.py:714-715`).
- **#17 Observabilidade — comparar logs e métricas (partial):** only benchmark snapshot comparison (`reliability_assurance.py:1254`); missing comparison of application logs and metrics.
- **#18 Observabilidade — correlacionar logs e métricas (planned):** no correlation code; external reference tools OpenTelemetry/Loki are absent and would need a research/design decision on a local, stdlib-only, no-telemetry implementation compatible with `README.md:8-10`.
- **#19 Observabilidade — detectar alterações logs e métricas (planned):** no change detection on logs/metrics; the existing monitor/webhook pipeline (`README.md:32`) is driven by saved multi-source queries, not by log or metric signals.

### agent-24-classification.md

### Observabilidade (tool reference: OpenTelemetry/Loki)
No OpenTelemetry, OTLP, Prometheus-scrape or Loki code, module registration or
documented integration exists anywhere in the repository; all seven entries
live only in the generated proposal backlog. Required to close:

- **#1 explicar** — an OTel/Loki data model and a logs+metrics explainer; today
  only a standalone local log viewer and Kubernetes Prometheus comparison.
- **#2 exportar** — metrics/OTLP/Loki export and optional attachment to a case;
  today only text/CSV/JSON log output.
- **#3 gerar relatório** — an actual logs-and-metrics report generator (reporting
  covers cases only).
- **#4 indexar** — an index for telemetry records (FTS5 indexes workspace rows
  only).
- **#5 inventariar** — a telemetry inventory; adjacent syslog/journald/macOS
  parsers handle supplied forensic artifacts only.
- **#6 validar** — schema validation of log/metric records; only filter-input
  checks exist.
- **#7 verificar integridade** — integrity checking for telemetry; the hash
  chain is scoped to evidence files.

### OpenCTI / STIX
The implemented surface is case → OpenCTI push (observables + one report),
OpenCTI observable lookup in search, STIX 2.1 export, TAXII pulls and ATT&CK
bundle indexing. Missing:

- **#8 acompanhar** — a dedicated STIX/OpenCTI object tracker (only generic
  saved-query diffs exist).
- **#9 classificar** — classification of arbitrary STIX objects (only TLP
  markings, ATT&CK typing and lookup labels).
- **#10 comparar** — any STIX object comparison/diff.
- **#11 correlacionar** — correlation driven from STIX objects themselves rather
  than emitted as relationships during case export/ATT&CK parsing.
- **#12 detectar alterações** — generic STIX object change history; only ATT&CK
  version metadata, monitor diffs and report-resend updates.
- **#13 explicar** — a STIX object/relationship explainer.
- **#16 indexar** — a general STIX object index; bulk STIX bundle import is
  explicitly listed as not delivered (`docs/ROADMAP.md:70-72`).
- **#17 inventariar** — an instance-wide STIX object inventory.
- **#18 validar** — full STIX 2.1 schema validation of arbitrary objects.
- **#19 verificar integridade** — hash/signature integrity verification for
  STIX objects and bundles.

### agent-25-classification.md

- **#1 PCAP — acompanhar capturas de pacotes** (partial): only static gap/timestamp reports on a finished capture (`capture_review.py:944,984`). Missing: continuous/streaming tracking of captures over time, or a scheduler wired to capture inputs. Live capture would also need an external tool decision (`Wireshark/tshark`) — deliberately not added.
- **#4 PCAP — correlacionar capturas de pacotes** (partial): `correlate_eve` works only on Suricata EVE/Zeek-derived events keyed by `flow_id` (`capture_review.py:828`). Missing: correlation of multiple PCAP/PCAPNG captures themselves, or of packet-level observations across captures without an external IDS log.
- **#5 PCAP — detectar alterações capturas de pacotes** (partial): can diff two captures (`compare_captures`, `capture_review.py:908`) and report gaps/clock anomalies (`:944,984`). Missing: versioned change history, persistent baselines and change alerts over a series of captures.
- **#6 PCAP — explicar capturas de pacotes** (planned): no implementation found. Missing: any function that turns capture analyses into a human-readable explanation (the cloud counterpart `describe_cloud_records` has no PCAP equivalent); only backlog IDs 38395-38475 document the intent.
- **#8 PCAP — gerar relatório capturas de pacotes** (partial): generic renderers exist (`reporting.py:234,390,659,856`) but no capture-specific report composer. Missing: a function that collects `validate_pcap` / `tcp_flow_summary` / `protocol_coverage` / `compare_captures` outputs into a bounded, renderable capture report with limitations.
- **#9 PCAP — indexar capturas de pacotes** (partial): `query_packets` / `apply_saved_filters` are in-memory (`capture_review.py:1158,1187`). Missing: persistent, reusable index (on-disk or DB) over many captures and saved-filter storage across sessions.
- **#10 PCAP — inventariar capturas de pacotes** (partial): inventories protocols, flows and TLS certificates inside a single capture (`capture_review.py:1590`, `pcap_offline.py:523,575`, `net_protocol_forensics.py:646`). Missing: a catalog/inventory across a set of capture files (file names, sizes, hashes, time ranges, interfaces).
- **#13 Postura cloud — acompanhar configurações e auditoria** (partial): coverage/retention/conflict checks are one-shot on supplied exports (`cloud_posture.py:5136,4045,3143,5041`). Missing: scheduled, repeat monitoring of cloud configuration and audit state with stored run-to-run diffs (`monitoring.py` is limited to intel artifacts, `monitoring.py:1-18`).
- **#16 Postura cloud — correlacionar configurações e auditoria** (partial): relation maps cover declared load-balancer, resource-graph and access-finding links (`cloud_posture.py:2219,3047,1216,4502`). Missing: a general correlation that joins audit events with configuration snapshots and reports unexplained/linkable entities across AWS/Azure/GCP/OCI in one result.

### agent-26-classification.md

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

### agent-27-classification.md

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

### agent-28-classification.md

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
- *

### agent-29-classification.md

- **#1 detectar alterações bundles/collections** — no diff/change report between two STIX bundles or TAXII collections; only incremental `added_after` pulls and ATT&CK version resolution. Arbitrary STIX bundle import is listed as not delivered (`docs/ROADMAP.md:70-72`).
- **#2 explicar bundles/collections** — no explain capability; raw object retrieval and ATT&CK detail views only.
- **#3 exportar bundles/collections** — bundle export works; TAXII collection export/push absent (read-only adapter).
- **#4 gerar relatório bundles/collections** — no report generator over imported bundles/collections; STIX `report` object is emitted only for case exports.
- **#5 indexar bundles/collections** — no FTS/search index for STIX bundle content and no collection-level indexing API; only SQL type indexes and LIKE queries.
- **#7 validar bundles/collections** — no full STIX 2.1 schema validator for arbitrary bundles/collections; only bounded ATT&CK bundle validation and TLP distribution validation.
- **#8 verificar integridade bundles/collections** — SHA-256 is computed and stored for the ATT&CK bundle but never compared to a trusted digest; no integrity check for TAXII collections.
- **#9 acompanhar diffs/histórico** — first-seen commit tracking exists, but no continuous monitoring or history walking (no remote Git by design).
- **#14 explicar diffs/histórico** — structured context/status only; no natural-language explanation.
- **#15 exportar diffs/histórico** — only sanitized secret findings are exported; diff/history records have no standalone export format.
- **#16 gerar relatório diffs/histórico** — summary dicts and PR security view only; no formatted report.
- **#17 indexar diffs/histórico** — in-memory stable keys only; no persistent index.
- **#19 validar diffs/histórico** — bounded parsing/validation only; no standalone schema validation.

Cross-cutting note: the reference tools (`stix2/taxii2-client`, `Gitleaks/detect-secrets`)
are intentionally never executed — the repo parses imported JSON offline and uses
stdlib-only equivalents (`garbage_intel/iac_code_audit.py:11`, `:1449-1508`;
`garbage_intel/modules/taxii.py:1-10`). No third-party tool availability/license
question blocks the implemented behaviors, and no `needs_research` status was
needed.

### agent-30-classification.md

- **#1 Verificar integridade diffs e histórico (partial)** — add an explicit integrity check
  over a supplied diff/history stream (detached checksum, hash chain or signature verification)
  for secret findings. Current code only parses diffs (`parse_git_diff:1996`), places findings in
  them (`findings_in_diff:2072`), compares baselines (`compare_secret_findings:1541`) and computes
  truncated SHA-256 fingerprints (`_digest:218`); no `verify` op is exposed on the `iac-audit`
  routes (`api.py:599-602`).
- **#2–#13 AI security / prompts e filtros (12 × planned)** — every proposed verb (acompanhar,
  classificar, comparar, correlacionar, detectar alterações, explicar, exportar, gerar relatório,
  indexar, inventariar, validar, verificar integridade) is backlog-only. Missing: any local
  prompt/filter record model, inventory with stable dedup keys and provenance, before/after diff,
  schema validation, hashing/integrity proof, index, export and report sections. `garak`/`PyRIT`
  are neither vendored nor referenced outside the backlog; the project's stdlib-only, offline,
  no-third-party-dependencies design means feasibility (subprocess/bundled-adapter, licence and
  offline behaviour) needs a decision before implementation. Any implementation must stay local
  and must not send analyst prompts to a third-party model.
- **#19 Explicar regras e eventos (partial)** — wire `attribution_report`, `record_rationale`,
  `capture_context` and `synthetic_log_examples` into one explain operation with stable reason
  codes for a single Sigma rule or event; today they are independent descriptive reports.

### agent-31-classification.md

- **#7 Acompanhar proveniência e assinaturas (partial)** — missing: a per-artifact provenance
  timeline/state registry and change feed that is monitored over time. Current code only
  catalogues CI workflows (`supply_chain.py:2295`), annotates origins (`:3093`) and compares two
  snapshots on demand (`:1812`); `monitoring.py:243` warns only about TLS/domain expiry. A
  provenance/signature monitor would need to persist observations and emit the existing webhook
  notifications without contacting a remote service.
- **#13 Exportar proveniência e assinaturas (partial)** — missing: a dedicated export operation
  (file/package with manifest, stable paths and SHA-256) for SLSA provenance, in-toto
  attestations and verification results. Today results are only serialised ad hoc via
  `Record.as_dict()` (`supply_chain.py:186`) and returned in JSON API envelopes
  (`api.py:480-486`, which are generic `status: "projected"` W3 projections at `api.py:965`).
- **#19 Acompanhar cadeias X.509 (partial)** — missing: certificate-chain building/validation
  (path construction, issuer linkage, trust-anchor and signature verification across the chain).
  `modules/x509.py:5-6` explicitly refuses chain validation; `network_packets.py:1736` only lists
  the certificates presented in a handshake, and `monitoring.py:243` only tracks expiry. Any
  implementation must remain read-only/offline and must not contact a CA or OCSP/CRL service.

### agent-32-classification.md

- **#1 Classificar cadeias X.509 (partial)** — add a chain classifier (self-signed / CA-anchored / weak /
  expired) with stable category codes; reuse `parse_certificate` and `certificate_provenance` rather than
  adding a new parser.
- **#2 Comparar cadeias X.509 (partial)** — no side-by-side chain diff. Need a deterministic comparison of
  subject/issuer/SAN/key/validity/fingerprints with added/removed members, reusing `compare_apk_signatures`
  and `fuzzy_distance_report` patterns.
- **#3 Correlacionar cadeias X.509 (partial)** — no chain-to-chain correlation; only sighting grouping and
  cert-name pivots. Need issuer/subject/SPKI linkage across stored observations with a stated confidence.
- **#4 Detectar alterações cadeias X.509 (partial)** — only expiry warnings. Need a before/after diff of
  saved chain inventories via the `monitoring.py` run machinery, ignoring fields that drift on their own.
- **#5 Explicar cadeias X.509 (partial)** — promote `dossier.py` TLS flags and parser `notes` into a dedicated
  explain operation with stable reason codes and explicit "not verified" statements.
- **#6 Exportar cadeias X.509 (partial)** — no chain export artifact; add a PEM/DER bundle plus metadata in
  the requested formats, with provenance per field and bounded output.
- **#7 Gerar relatório cadeias X.509 (partial)** — case reports include a TLS leaf section only; add a
  chain-specific section selector to `reporting.py`.
- **#8 Indexar cadeias X.509 (partial)** — no certificate index. Define a stable key (SHA-256/SPKI pin,
  serial, issuer) and integrate with FTS5/parser_cache without indexing key material.
- **#10 Validar cadeias X.509 (partial)** — no offline chain-path validator (issuer linkage, basic
  constraints, validity window, revocation). Handshake trust via `net.py` covers only a live leaf; a
  stdlib-only structural validator with an explicit `unverified` verdict is missing.
- **#11 Verificar integridade cadeias X.509 (partial)** — no X.509 signature verification; stdlib cannot do
  it. Need at least a structural integrity proof (hash chain of DER bytes, issuer/subject linkage, tamper
  evidence) that never claims cryptographic verification.
- **#12–#19 Testes de API (all needs_research)** — the shared blocker is Schemathesis: not installed, not
  declared, license/availability unverified offline, and GARBAGE is stdlib-only by design. A decision is
  needed on (a) whether to adopt the external tool or implement a bounded stdlib conformance checker for
  operator-supplied spec + recorded responses, and (b) an authorization guardrail so no third-party API is
  fuzzed without explicit scope. Incidentally useful existing pieces: `reliability_assurance.py:985,1001,1181`
  (AST API-surface extraction/comparison and static route-contract diff), `docs/API_REFERENCE.md` and
  `tests/test_api.py` — none of which read an OpenAPI document or an HTTP response.

Top three gaps: (1) Schemathesis is absent and the whole API-testing family (#12–#19) i

### agent-33-classification.md

### Planned — no implementation (16 capabilities)

- **Rows 1-4 — Testes de API (indexar / inventariar / validar / verificar integridade OpenAPI e respostas).**
  Missing: an OpenAPI document parser/indexer, an operation/response inventory, a spec-conformance
  and response-schema validator, and an integrity (hash/fingerprint + before/after) check for
  specs and captured responses. Also missing any binding to the app (CLI/API/UI) and the nine
  backlog output formats. The named reference tool (Schemathesis) is third-party and would
  conflict with the repo's stdlib-only, no-network design unless its capabilities are
  reimplemented locally; that design decision is unresolved. No security-policy blocker:
  contexts limit testing to explicitly authorised assets/services.
- **Rows 5-16 — Threat modeling (all 12 operations on trust boundaries).**
  Missing: entirely new offline model for declaring/importing trust boundaries, plus the twelve
  operations — tracking, classification, comparison, correlation, change detection, explanation,
  export, report generation, indexing, inventory, validation and integrity verification.
  No code, no module-registry entry and no design doc beyond the backlog proposals; the only
  "threat model" text in the repo is the project's own security documentation
  (`docs/SECURITY.md:6`, `docs/NET_HARDENING.md:9`), which is not this feature.
  Reference tools Threat Dragon/pytm are external; a local stdlib reimplementation would be
  needed to respect the no-dependency design (unresolved). All operations target system
  artifacts (trust boundaries), not people, so none are rejected by the security policy.

### Existing with caveats (rows 17-19)

- The three timeline capabilities are real, tested *library* functions, but the app-facing
  W3 HTTP route (`POST /api/w3/hunt/timeline`, `garbage_intel/api.py:512`) dispatches to the
  generic projection analyzer (`garbage_intel/api.py:837-922`, `"status": "projected"`) and
  does not execute `temporal_hunt`/`hunt_timeline` functions. Missing: real execution wiring
  from the API/UI to the pure modules, and explicit emitters for the nine backlog output
  formats (CSV, CycloneDX, HTML, JSON, JSON Lines, Markdown, SARIF, SQLite, STIX 2).
  This matches the project's documented architecture for offline wave-3 modules
  (`DEVELOPMENT_STATUS.md`, "Offline modules (wave 3) ... no HTTP routes"), so it is recorded
  as a caveat rather than a status downgrade.

### Needs research

- None: the reference tools (Schemathesis, Threat Dragon/pytm, Plaso/Timesketch) are known
  open-source projects with documented capabilities; the proposals are "inspired by" those
  capabilities rather than requiring integration of the tools, and Plaso/Timesketch export
  import is already covered locally by `garbage_intel/temporal_hunt.py:1045`, `:1159`.

### Rejected / duplicates

- No capability in this slice was rejected under the security policy, and no two capabilities
  in this slice are the same behavi

### agent-34-classification.md

**Timeline forense (partial)**
- #2 detectar alterações: add a change/tamper detector over imported Plaso/Timesketch event records (hash chain or versioned comparison), not just anomaly/duplicate/skew signals.
- #4 exportar: dedicate export flow for imported forensic timeline events (JSON Lines/CSV/HTML/Markdown/JSON) with per-field provenance; `temporal_hunt` currently returns in-memory dicts and explicitly performs no file I/O.
- #5 gerar relatório: build a report renderer over imported Plaso/Timesketch event sets; today only coverage/case-timeline reports exist.
- #6 indexar: index imported forensic timeline events (parser, event id, provenance); FTS5 currently covers case observations only.
- #9 verificar integridade: add an integrity chain/verification endpoint for timeline events; the existing hash chain protects evidence custody events only.

**Transparência / Rekor (needs_research)**
- #10 acompanhar, #11 classificar, #12 comparar, #13 correlacionar, #14 detectar alterações, #15 explicar: no Rekor/transparency-log proof data model exists anywhere in the repo (verified by full-repo grep). Need offline documentation of Rekor proof structures (inclusion proof, signed entry timestamp, checkpoint, UUID/log index) before any of these operations can be specified or implemented; no live service may be contacted under the repo's offline policy.

**Transparência / Rekor (partial)**
- #16 exportar: export real log proofs / verification bundles, not only locally generated hash manifests and custody events.
- #17 gerar relatório: report over imported log proofs, not only the local deletion/custody proof chain.
- #18 indexar: include proof entries and their hashes in a searchable index (currently only evidence text/sha256 is indexed).
- #19 inventariar: inventory Rekor-style Proof objects with UUID, log index, tree size and proof hash.

No capability in this slice is `rejected` under the security policy: none involves people search/profiling, unauthorized access, exploitation, stealth collection or credential theft.

### agent-35-classification.md

- **#1 — validar provas de logs (planned):** no Rekor log-proof parser/validator. Missing: an offline reader for transparency-log entries (inclusion proof, signed entry timestamp, log index, leaf hash) with per-field provenance. Adjacent receipt/Signature helpers (`acquisition_workflow.py:808,1135`, `acquisition_ops.py:1924`) cover only local receipts and explicitly refuse to claim external trust (`acquisition_workflow.py:822-823`).
- **#2 — verificar integridade provas de logs (planned):** no Merkle/inclusion-proof or signed-entry-timestamp integrity check. Missing: verification that a supplied proof binds the artifact hash to the logged entry; local hash chains (`custody.py:29,74`) and in-toto signatures (`supply_chain.py:1520`) are different trust models.
- **#3 — acompanhar CVE e advisories (partial):** CVE tracking exists via CISA KEV refresh/cache (`cisa_kev.py:359,366,399`) and monitors (`monitoring.py:146`, `intel.py:379`); missing an advisory identifier tracker (GHSA/PYSEC/OSV ids are not artifact types) and a diff between successive KEV snapshots.
- **#7 — detectar alterações CVE e advisories (partial):** only static contradiction detection (`vuln_context.py:1545`) and scanner-finding state changes (`vuln_lifecycle.py:1574`) exist; missing record-level change detection across NVD/OSV/KEV snapshots (no stored history to diff).
- **#8 — explicar CVE e advisories (partial):** `dossier.py:1062` explains CVEs and folds in OSV facts, but there is no standalone advisory explanation and advisory ids are not detectable artifacts (`intel.py:40-60`). Missing: an advisory-native explainer accepting GHSA/PYSEC/RUSTSEC records.
- **#10 — gerar relatório CVE e advisories (partial):** only the CVE dossier plus generic CSV/HTML/Markdown/JSON renderers (`reporting.py:234,390,659,856`); missing a CVE/advisory-specific report section and any advisory-only report.
- **#11 — indexar CVE e advisories (partial):** only narrow in-memory indexes (`vuln_lifecycle.py:399` fix evidence; `vuln_context.py:1711` VEX by product/CVE) and a generic FTS5 index over cases/entities/sources/evidence (`db.py:1110,1126`). Missing: a searchable CVE/advisory record index with field provenance.
- **#12 — inventariar CVE e advisories (partial):** coverage helpers (`vuln_lifecycle.py:1645,1698,2931`) compare an operator inventory against findings; missing: an inventory builder that enumerates CVE/advisory records from imported NVD/OSV/KEV documents with source references.
- **#14 — verificar integridade CVE e advisories (partial):** KEV snapshots carry a SHA-256 (`cisa_kev.py:177,347`), but cache reads only check the digest's format (`:190-214`), not the bytes; missing digest recomputation on read and integrity verification for NVD/OSV advisory records.
- **#15–#19 — Vídeo frames e timestamps (planned):** no module, function, route, engine or test exists. `media-forensics` is registered as `planned` (`db.py:416-420`, `docs/MODULE_DEVELOPMENT.md:30-31`) and explicitly listed as miss

### agent-36-classification.md

- **#1–#7 — Vídeo frames e timestamps (planned):** no module, function, route or
  test exists. Missing: a standard-library-safe or optional-engine frame/timestamp
  reader behind FFmpeg/MediaInfo, plus the seven operations (explain, export,
  report, index, inventory, validate, integrity). All seven are explicitly listed
  as `planned` in `DEVELOPMENT_STATUS.md:65`, `docs/ROADMAP.md:88,232`,
  `docs/MODULE_DEVELOPMENT.md:31`, `docs/ARCHITECTURE.md:99` and
  `docs/SNIPER.md:328`; the tools are named but not installed/called anywhere.
- **#8 — acompanhar EVTX (partial):** only bookmark references exist
  (`windows_artifacts_advanced.py:1602,1664`); missing file watching/tailing and
  any Hayabusa/Chainsaw live follow.
- **#9 — classificar EVTX (partial):** classification is by file name only
  (`windows_artifacts.py:223`); missing BinXML event/provider classification
  (explicitly out of scope at `docs/WINDOWS_ARTIFACTS.md:20-30`).
- **#10 — comparar EVTX (partial):** no EVTX-to-EVTX comparison at all; missing a
  function that takes two EVTX byte streams/record sets and reports differences
  (changes in record counts, IDs, channels, metadata).
- **#11 — correlacionar EVTX (partial):** `correlate_boot_events` works only on
  records carrying `event_id` from a trusted full parser or labelled input;
  missing the full-parser link so raw EVTX bytes can be correlated end to end.
- **#14 — exportar EVTX (partial):** missing BinXML payload export/rendered
  messages; current output is 24-byte record headers and bookmark references,
  and export is memory-only.
- **#15 — gerar relatório EVTX (partial):** missing an EVTX-specific report
  section/template; only generic CSV/HTML/Markdown/JSON renderers exist.
- **#16 — indexar EVTX (partial):** missing an EVTX record index/search;
  `build_evtx_triage_queries` produces inert XPath strings with
  `executed: False` (`windows_artifacts_advanced.py:1579,1588`).
- **#19 — verificar integridade EVTX (partial):** missing an EVTX-native
  integrity check; can only rely on generic evidence custody hashes after
  ingestion (`custody.py:74`, `evidence.py:300`).

Status counts: **4 existing** (#12, #13, #17, #18), **8 partial**
(#8, #9, #10, #11, #14, #15, #16, #19), **7 planned** (#1–#7),
**0 rejected**, **0 needs_research**, **0 duplicates**.

### agent-37-classification.md

- **#1 acompanhar (Registry)** — no registry-specific tracking: change detection is point-in-time over two caller-supplied snapshots (`windows_forensics.py:1635`); no snapshot persistence, scheduling or watch history. Generic `monitoring.py` only schedules saved multi-source queries.
- **#2 classificar (Registry)** — only REG-type decoding and audit-policy categorisation; missing a general classifier of hives/values (role/sensitivity/artifact class) with provenance and multi-format output.
- **#4 correlacionar (Registry)** — missing general cross-hive/cross-value correlation; only `correlate_usb_drive_letters` (`windows_artifacts_ext.py:1543`) and BagMRU→path reconstruction exist.
- **#6 explicar (Registry)** — missing a dedicated explainer; only cautionary notes embedded in parser output.
- **#7 exportar (Registry)** — missing any writer for hives/values; `parse_reg_export` is the inverse and the W3 route returns only in-memory JSON. No JSONL/CSV/SARIF/CycloneDX/STIX export path.
- **#8 gerar relatório (Registry)** — missing a registry/hive report section; `report_sections.py` has no registry or YARA coverage, so generic reports cannot present hives with per-field provenance.
- **#9 indexar (Registry)** — missing a persistent index / stable identifiers / cross-case search; only a transient path-keyed dict in `read_hive`.
- **#11 validar (Registry)** — missing a standalone validator with a per-record verdict; validation is incidental to parsing (`ArtifactFormatError` plus notes).
- **#12 verificar integridade (Registry)** — missing hive-specific integrity verification (hash/manifest of hive bytes); structural header/cell checks exist, and generic evidence SHA-256 custody applies only to uploaded evidence.
- **#13 acompanhar (YARA)** — missing scheduled tracking of rules/matches and a match history; `ruleset_drift`/`release_notes` require explicit invocation and cover rules only.
- **#14 classificar (YARA)** — missing a unified rule/match classifier; metadata extraction (`yara_rule_metadata`) and signal separation (`separate_signals`) are partial building blocks.
- **#16 correlacionar (YARA)** — missing general rule↔match correlation / lineage; only sensor-alert helpers and metadata-attached scan summaries exist.
- **#18 explicar (YARA)** — missing a standalone rules+matches explainer; rule metadata and UI match notes do not cover the requested output formats.
- **#19 exportar (YARA)** — missing export of match results; rule packages export cleanly (`export_package`) but matches remain in-memory JSON with no JSONL/CSV/SARIF/CycloneDX/STIX path.

### agent-38-classification.md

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
- #11 Explicar macOS — turn parser `warnings` and evidence-vs-absence labels into reason-

### agent-39-classification.md

All ten capabilities are `planned` (documented backlog proposals only); none is `existing`, `partial`,
`needs_research` or `rejected`. Common missing pieces: (a) no FFmpeg/ffprobe integration at all —
the dependency is explicitly listed as not integrated (`docs/SNIPER.md:328`) and would need the same
optional/explicit-consent treatment as Tesseract/OCR and video frames (`docs/AUDITORIA_PLATAFORMA.md:35`);
(b) no audio-specific model or schema for streams/spectrograms in `garbage_intel/**` (the `media-forensics`
capability is registered at version `0.0.0`, status `planned`, `garbage_intel/db.py:415-422`);
(c) none of the nine output variants (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown,
CycloneDX, STIX 2.1) is wired to an audio flow. Per capability:

1. **Comparar** — missing before/after diff of stream/spectrogram metadata; `garbage_intel/compare.py` covers account/domain lookups only.
2. **Correlacionar** — no cross-correlation/alignment of two audio streams or their spectrograms.
3. **Detectar alterações** — no change detection between two captures of the same audio artifact.
4. **Explicar** — no explanation layer turning FFmpeg/spectrogram output into analyst-readable findings.
5. **Exportar** — no export of extracted audio streams or spectrogram images as discrete artifacts.
6. **Gerar relatório** — no report section for audio analysis.
7. **Indexar** — no audio stream/spectrogram index (FTS5 currently indexes case entities only).
8. **Inventariar** — no ffprobe-driven inventory with per-field provenance and stable dedup key; only generic file metadata/hashing exists.
9. **Validar** — no schema validator for audio stream/spectrogram records with per-record errors.
10. **Verificar integridade** — no stream-level integrity verification (only whole-file SHA-256 custody).

## Final status counts (post-correction, authoritative)

- existing: 198
- partial: 356
- planned: 135
- rejected: 0
- needs_research: 43

Includes 20 debug corrections, 7 R3 downgrades and ETAPA 002 Git closure (24 capabilities).
