# Stage 01 — audit slice 30 classification (agent 30)

Source slice: `.orchestra/input/clusters/stage01-slice-30.md` (19 capabilities, 1539 backlog
proposals across three domains: secrets in code, AI/prompt security, and Sigma rules/events).
Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
for real implementations, inspecting behaviour rather than names. The generated proposal dump
(`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`) and
`docs/implementation/BACKLOG_CLUSTERS.json` were used only to confirm that the remaining
capabilities are backlog-only, not as implementation evidence. The three reference tools are
*inspiration only*: Gitleaks/detect-secrets are not installed or invoked (Gitleaks/TruffleHog
output is **imported** as data, `iac_code_audit.py:1449`), and `garak`/`PyRIT` appear nowhere
in code or design docs. No capability in this slice involves people search/profiling,
unauthorised access, exploitation of third parties, stealth collection or credential theft,
so none is `rejected` on policy grounds. The AI-security proposals are scoped to analyst-
supplied local files (defensive analysis of one's own prompts/filters); any future work must
stay offline/local and must not submit prompts to a third-party model.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Segredos em código — verificar integridade diffs e histórico | 6724-6804 | partial | `garbage_intel/iac_code_audit.py:1387` (`scan_secrets`), `:1449` (`import_secret_reports`), `:1541` (`compare_secret_findings`), `:1996` (`parse_git_diff`), `:2072` (`findings_in_diff`), `:218` (`_digest` SHA-256 fingerprint); `garbage_intel/data_governance.py:2418` (`_SECRET_PATTERNS`), `:2488` (`SecretFinding` with `fingerprint`); `garbage_intel/api.py:601-602` (`iac-audit` review/secrets routes expose `diff`/`findings-in-diff`/`compare`/`import`/`scan`, no `verify` op); `docs/W3_15B.md:31-43` | Diff parsing, secret scanning, report import, baseline comparison and truncated-hash fingerprints all exist, but no operation verifies the *integrity* of a diff/history (no hash-chain/signature/detached-checksum check over the commit/diff stream, unlike acquisition `verify` at `api.py:539`). Only the generic evidence-custody hash chain exists (`README.md:21`). |
| 2 | Segurança de IA — acompanhar prompts e filtros | 21223-21303 | planned | no match after searching `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**` for a prompt/filter tracker or garak/PyRIT integration; only backlog `...FUNCIONALIDADES.md:21252` and `docs/implementation/BACKLOG_CLUSTERS.json:68019` | Backlog only. Generic `monitoring.py` schedules saved queries, not prompt/filter versions. Existing AI code is the assistant/investigator (`garbage_intel/assistant.py`, `garbage_intel/llm.py`, `garbage_intel/ai_agent.py`) — not prompt-security tooling. |
| 3 | Segurança de IA — classificar prompts e filtros | 20737-20817 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20766`, `docs/implementation/BACKLOG_CLUSTERS.json:68142` | Backlog only. No taxonomy/classifier for prompt or filter records. `code_iac_audit.py` classifies code findings into ASVS, a different domain. |
| 4 | Segurança de IA — comparar prompts e filtros | 20575-20655 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20604`, `docs/implementation/BACKLOG_CLUSTERS.json:68265` | Backlog only. `garbage_intel/compare.py` compares saved account/domain lookups, not prompts/filters. Not a duplicate of #5: compare = before/after diff, correlate = cross-record linkage. |
| 5 | Segurança de IA — correlacionar prompts e filtros | 20656-20736 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20685`, `docs/implementation/BACKLOG_CLUSTERS.json:68388` | Backlog only. Correlation here is between prompt/filter records, not between people — no policy issue, but no implementation. |
| 6 | Segurança de IA — detectar alterações prompts e filtros | 20818-20898 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20847`, `docs/implementation/BACKLOG_CLUSTERS.json:68511` | Backlog only. No before/after diff over prompt or filter definitions. |
| 7 | Segurança de IA — explicar prompts e filtros | 20899-20979 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20928`, `docs/implementation/BACKLOG_CLUSTERS.json:68634` | Backlog only. `garbage_intel/reporting.py` explains case records, not prompt/filter content. |
| 8 | Segurança de IA — exportar prompts e filtros | 20980-21060 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:21009`, `docs/implementation/BACKLOG_CLUSTERS.json:68757` | Backlog only. Generic JSON/CSV/HTML export (`reporting.py:234,390,659,856`) has no prompt/filter section; `tools/evidence_export.py` exports evidence bytes only. |
| 9 | Segurança de IA — gerar relatório prompts e filtros | 21061-21141 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:21090`, `docs/implementation/BACKLOG_CLUSTERS.json:68880` | Backlog only. Report engine is case-oriented and has no prompt-security section selector. |
| 10 | Segurança de IA — indexar prompts e filtros | 21142-21222 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:21171`, `docs/implementation/BACKLOG_CLUSTERS.json:69003` | Backlog only. FTS5 global search (`README.md:49`) indexes case entities, not prompt/filter records. |
| 11 | Segurança de IA — inventariar prompts e filtros | 20413-20493 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20442`, `docs/implementation/BACKLOG_CLUSTERS.json:69126` | Backlog only. No prompt/filter inventory or stable dedup key. No third-party deps allowed, so garak/PyRIT could not simply be imported. |
| 12 | Segurança de IA — validar prompts e filtros | 20494-20574 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:20523`, `docs/implementation/BACKLOG_CLUSTERS.json:69249` | Backlog only. `garbage_intel/validation.py` validates generic API input/schema, not prompt or filter schemas. `docs/SECURITY.md:110` notes a prompt injected through a search result cannot delete anything — a containment property, not prompt validation. |
| 13 | Segurança de IA — verificar integridade prompts e filtros | 21304-21384 | planned | no match after searching the same paths; backlog `...FUNCIONALIDADES.md:21333`, `docs/implementation/BACKLOG_CLUSTERS.json:69372` | Backlog only. `llm.py:218` budgets system-prompt tokens; it does not hash or prove integrity of prompts/filters. |
| 14 | Sigma — acompanhar regras e eventos | 47467-47547 | existing | `garbage_intel/detection_lifecycle.py:1580` (`rule_state`), `:1619` (`change_state`), `:1745` (`list_alerts`), `:1749` (`alert_frequency`), `:1836` (`noisy_rules`), `:1798` (`rules_without_alerts`); `tests/test_w3_18a.py:283,348`, `tests/test_w10_gap_18a.py:124`; `garbage_intel/api.py:612` (`detection/state` route) | Tested lifecycle-state and alert-frequency tracking over rules/events with a local JSON registry; provenance recorded, no network. |
| 15 | Sigma — classificar regras e eventos | 46981-47061 | existing | `garbage_intel/detection_lifecycle.py:793` (`attack_mapping`), `:2811` (`sigma_coverage_report`), `:2893` (`map_controls`); `tests/test_w3_18a.py:164`, `tests/test_w3_18b.py:234`; `garbage_intel/api.py:610-611` | Rules are classified by ATT&CK tags, log-source format coverage and control mapping; outdated tags are highlighted. Tested and deterministic. |
| 16 | Sigma — comparar regras e eventos | 46819-46899 | existing | `garbage_intel/detection_lifecycle.py:3891` (`compare_rule_asts`), `:3307` (`compare_sensor_alerts`), `:2310` (`compare_suppressions`), `:3432` (`ruleset_drift`), `:1362` (`diff_conversion`); `tests/test_w3_18b.py:388,418,520`, `tests/test_w3_18b_gaps.py:160,193,202` | Dedicated, tested before/after and cross-environment comparisons of rules and alerts, with canonical ASTs and stable digests. |
| 17 | Sigma — correlacionar regras e eventos | 46900-46980 | existing | `garbage_intel/detection_lifecycle.py:901` (`parse_correlation_rule`), `:972` (`correlation_windows`), `:3307` (`compare_sensor_alerts`), `:793` (`attack_mapping`); `tests/test_w3_18a.py:186,196`, `tests/test_w3_18b.py:388`; `docs/W3_15A` counterpart in `api.py:611` (`detection/convert`) | Correlation of Sigma rules to ATT&CK and of alerts into flows, with parsed correlation rules/windows, is implemented and tested. Limitation: the module docstring (`detection_lifecycle.py:10-13`) states aggregations (`1 of them`, `| count()`) are not evaluated — only named selections with AND/OR/NOT. |
| 18 | Sigma — detectar alterações regras e eventos | 47062-47142 | existing | `garbage_intel/detection_lifecycle.py:3028` (`detect_field_renames`), `:3432` (`ruleset_drift`), `:2442` (`release_notes`), `:1362` (`diff_conversion`), `:3499` (`update_checklist`); `tests/test_w3_18b.py:130,288,418`; `garbage_intel/api.py:610` | Tested change detection: field renames between versions, approved-vs-observed drift, and classified release notes. |
| 19 | Sigma — explicar regras e eventos | 47143-47223 | partial | `garbage_intel/detection_lifecycle.py:3683` (`attribution_report`), `:3590` (`record_rationale`), `:3387` (`capture_context`), `:3938` (`synthetic_log_examples`), `:650` (`render_false_positive_doc`); `tests/test_w3_18b.py:447,494`, `tests/test_w3_18b_gaps.py:36,202` | Explanatory building blocks exist (attribution, change rationale, captured context, synthetic examples, false-positive docs) and are tested, but there is no single operation that explains an arbitrary Sigma rule/event in plain language with stable reason codes, as the proposals require. |

No duplicates: all 19 verb+domain pairs are distinct. The closest pairs
(`comparar` vs `correlacionar`, `acompanhar` vs `detectar alterações`, `indexar` vs
`inventariar`, `validar` vs `verificar integridade`) perform different operations in the code
and none is the same behaviour as another row.

## Gaps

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

## Applied corrections

- Sigma — detectar alterações regras e eventos → `partial` (orchestrator consolidation; see `.orchestra/results/stage01/corrections.json` and R3 review).
