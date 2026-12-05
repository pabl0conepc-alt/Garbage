# Stage 01 — audit agent 33 classification

Scope: the 19 distinct capabilities in `.orchestra/input/clusters/stage01-slice-33.md`,
classified against the current GARBAGE repository (local files only, no network).
Statuses are one of `existing`, `partial`, `planned`, `rejected`, `needs_research`.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Testes de API — indexar OpenAPI e respostas | 9478-9558 | planned | No match after searching `README.md`, `docs/`, `garbage_intel/**` (incl. `modules/`), `tools/**`, `web/**`, `tests/**` for `schemathesis|openapi|swagger|contract.test|response validation|api spec`. Only hits are Kubernetes CRD fields `openAPIV3Schema` at `garbage_intel/k8s_audit.py:2268`, `:2286`, `:2422` and `tests/test_w3_10b.py:678`, and the project's own test notes at `docs/ROADMAP.md:182` — none parse/index an OpenAPI document or API responses. Proposal text: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:9517`. | Documented only as an unchecked backlog proposal; no OpenAPI parser or index exists. Not a security rejection: testing explicitly authorised services is allowed by policy. |
| 2 | Testes de API — inventariar OpenAPI e respostas | 8749-8829 | planned | No match after the same repo-wide search as row 1; `garbage_intel/schema_audit.py:1-5` audits **SQLite** schema/migrations/WAL, not OpenAPI or HTTP responses. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:8788`. | No inventory of API operations/responses exists. Distinct operation (inventory) from row 1 (index) — not a duplicate. |
| 3 | Testes de API — validar OpenAPI e respostas | 8830-8910 | planned | No match after the same repo-wide search as row 1. `garbage_intel/validation.py:1-13` is shared *input* validation for the loopback API/CLI (strings, ids, paths), not schema/response conformance validation. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:8869`. | No spec-conformance or response-validation code. Distinct from rows 1-2. |
| 4 | Testes de API — verificar integridade OpenAPI e respostas | 9640-9720 | planned | No match after the same repo-wide search as row 1; integrity primitives exist for **evidence/custody** (`garbage_intel/evidence.py`, `garbage_intel/custody.py`) and case packages, not for OpenAPI documents or captured responses. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:9679`. | No hashing/integrity check for API specs or responses. Distinct from rows 1-3. |
| 5 | Threat modeling — acompanhar limites de confiança | 20251-20331 | planned | No match after searching all repo files for `trust[ _-]?boundar|threat[ _-]?model|pytm|threat.?dragon|limites de confiança`. Only hits are the project's *own* threat-model write-ups `docs/SECURITY.md:6` and `docs/NET_HARDENING.md:9` (and `docs/PLUGIN_SANDBOX.md`, `docs/NATIVE_FALLBACKS.md` references), plus backlog inputs. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:20290`. | No trust-boundary tracking module. Defensive activity; not security-rejected. |
| 6 | Threat modeling — classificar limites de confiança | 19765-19845 | planned | Same no-match search as row 5. `garbage_intel/operator_workbench.py:3797` `note_boundary()` separates private notes from case facts (privacy), not trust-boundary classification. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19804`. | Distinct operation from row 5. |
| 7 | Threat modeling — comparar limites de confiança | 19603-19683 | planned | Same no-match search as row 5; no code compares trust boundaries or threat models. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19642`. | Distinct operation. |
| 8 | Threat modeling — correlacionar limites de confiança | 19684-19764 | planned | Same no-match search as row 5. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19723`. | "Correlate" applies to **trust boundaries** (system artifacts), not people; the security policy's person-correlation prohibition is not triggered. Distinct operation. |
| 9 | Threat modeling — detectar alterações limites de confiança | 19846-19926 | planned | Same no-match search as row 5; no diff/drift detection for trust boundaries. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19885`. | Distinct operation. |
| 10 | Threat modeling — explicar limites de confiança | 19927-20007 | planned | Same no-match search as row 5; no explanation engine for trust boundaries. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19966`. | Distinct operation. |
| 11 | Threat modeling — exportar limites de confiança | 20008-20088 | planned | Same no-match search as row 5; the export code that exists is STIX/MISP/IOC (`garbage_intel/cti_export.py`) and reports, not threat models/trust boundaries. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:20047`. | Distinct operation. |
| 12 | Threat modeling — gerar relatório limites de confiança | 20089-20169 | planned | Same no-match search as row 5; `garbage_intel/reporting.py` and `garbage_intel/report_sections.py` render case reports, not trust-boundary reports. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:20128`. | Distinct operation. |
| 13 | Threat modeling — indexar limites de confiança | 20170-20250 | planned | Same no-match search as row 5; FTS5 global search (`README.md` "System") indexes case records, not trust boundaries. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:20209`. | Distinct operation. |
| 14 | Threat modeling — inventariar limites de confiança | 19441-19521 | planned | Same no-match search as row 5. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19480`. | Distinct operation. |
| 15 | Threat modeling — validar limites de confiança | 19522-19602 | planned | Same no-match search as row 5; no schema/consistency validation for trust-boundary models. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:19561`. | Distinct operation. |
| 16 | Threat modeling — verificar integridade limites de confiança | 20332-20412 | planned | Same no-match search as row 5; no integrity verification for trust-boundary models. Proposal: `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:20371`. | Distinct operation. |
| 17 | Timeline forense — acompanhar eventos temporais | 24139-24219 | existing | Real, tested offline functions that track event streams: `garbage_intel/temporal_hunt.py:543` `detect_frequency_shifts` (bucket counts, spikes/drops; G-0918) and `:921` `telemetry_gaps` (G-0924); `garbage_intel/hunt_timeline.py:1128` `sliding_window_counts` (G-0917) and `:468` `render_timeline` (G-0907). Tests: `tests/test_w3_19b.py:22`, `tests/test_w3_19a.py:357`. Docs: `docs/W3_19B.md:21`, `:27`; `docs/W3_19A.md:18`, `:28`. | Library-level implementation (pure, stdlib, operator-supplied events; no people profiling). Caveat: the HTTP/UI W3 route is a projection stub — `garbage_intel/api.py:837` `_w3_analyze` returns counts/digests with `"status": "projected"` and never calls these functions. |
| 18 | Timeline forense — classificar eventos temporais | 23653-23733 | existing | Real, tested classification helpers: `garbage_intel/temporal_hunt.py:1313` `annotate_event` (controlled categories; G-0931), `:684` `group_auth_events` (G-0920), `:711` `compare_windows_logons` (interactive vs non-interactive; G-0921), `:1210` `filter_plaso` (parser presets; G-0929), `:1459` `group_by_temporal_signature` (G-0934). Tests: `tests/test_w3_19b.py:257`, `:82`, `:321`. Docs: `docs/W3_19B.md:34`, `:37`. | Same library-level caveat as row 17: reachable via Python API, not real execution through the W3 HTTP route. |
| 19 | Timeline forense — comparar eventos temporais | 23491-23571 | existing | Real, tested comparison functions: `garbage_intel/temporal_hunt.py:1067` `compare_timelines` (Plaso vs internal, provenance never merged; G-0927), `:622` `compare_task_periodicity` (G-0919), `:711` `compare_windows_logons` (G-0921); `garbage_intel/hunt_timeline.py:1231` `compare_hypothesis` and `:1280` `compare_session` (G-0904). Tests: `tests/test_w3_19b.py:186`, `:47`; `tests/test_w3_19a.py:426`, `:397`. Docs: `docs/W3_19B.md:30`; `docs/W3_19A.md:15`. | Same library-level caveat as row 17. Plaso/Timesketch exports are *imported* (`:1045` `import_plaso_timeline`, `:1159` `import_timesketch_results`); the external tools themselves are never executed. |

## Gaps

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
  in this slice are the same behavior (each is a distinct operation on its domain object).

## Applied corrections

- Testes de API — indexar OpenAPI e respostas → `needs_research` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
