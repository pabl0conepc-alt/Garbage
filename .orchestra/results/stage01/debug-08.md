# Stage 01 — debug agent D08 verification (reports 29–32)

Scope: `.orchestra/results/stage01/agent-29-classification.md`, `agent-30-classification.md`,
`agent-31-classification.md`, `agent-32-classification.md` (19 capabilities each, 76 total),
cross-checked against `.orchestra/input/clusters/stage01-slice-{29,30,31,32}.md` and the cited
source/docs/tests. Independently inspected behaviour, not just names. Nothing outside this
report file was modified.

## Verdict

**Issues found — minor, non-blocking.** All 76 classifications were spot-checked. Every cited
file exists, every line range is in bounds, and the implementations behind the `existing` and
`partial` statuses are real (TAXII/ATT&CK inventory, secret-finding diff/PR tooling, Sigma
lifecycle reports, supply-chain verification, X.509 inventories). There are **no false
`existing`**, **no false `planned`**, **no wrong duplicate-of marks** (all four reports correctly
report none — the slices partition 19 distinct verb+domain pairs each), and **no policy
violation**: no classified capability performs people/username search, unauthorized access,
exploitation, stealth collection or credential theft.

The issues are evidence-quality defects (wrong line/name pointers in the rows listed below)
plus four advisory "rules-only" gaps in Sigma capabilities that the D10 precedent would demote
to `partial`. None changes a verdict that would block Stage 01.

## Findings

| report | capability | problem | corrected status | evidence |
| --- | --- | --- | --- | --- |
| agent-30 | #2–#13 Segurança de IA — todos os 12 verbos (acompanhar…verificar integridade) | Backlog-dump line citations are systematically 10 entries early. Cited `...FUNCIONALIDADES.md:21252`, `:20766`, `:20604`, `:20685`, `:20847`, `:20928`, `:21009`, `:21090`, `:21171`, `:20442`, `:20523`, `:21333` resolve to *other* proposals (e.g. `:21252` = entry 21213 "indexar prompts e filtros"; `:20442` = entry 20403 "Threat modeling — verificar integridade limites de confiança", a different domain). The reports used offset +29 from the slice ID; the dump actually uses +39 (entry 21223 → file line 21262). | `planned` (unchanged) | Actual first proposal lines: acompanhar 21262, classificar 20776, comparar 20614, correlacionar 20695, detectar alterações 20857, explicar 20938, exportar 21019, gerar relatório 21100, indexar 21181, inventariar 20452, validar 20533, verificar integridade 21343 (`grep -n -m1`); `sed -n '21252p'` shows "indexar", not "acompanhar". |
| agent-30 | #3 Segurança de IA — classificar | Wrong module cited as the ASVS classifier: "`code_iac_audit.py` classifies code findings into ASVS". `garbage_intel/code_iac_audit.py` has zero `ASVS` matches; the mapper is `garbage_intel/iac_code_audit.py:1884 map_asvs` (docstring G-0748). | `planned` (unchanged) | `grep -rn "ASVS\|map_asvs" garbage_intel/*.py` → only `iac_code_audit.py:6,65,122,1880,1884,1904`; `docs/W3_15B.md:43` documents `map_asvs`. |
| agent-31 | intro tool note + #13 Supply chain — exportar | Two citations of `api.py:965` for `_w3_analyze` / the "status: projected" W3 projection. `_w3_analyze` is defined at `garbage_intel/api.py:837` and emits `"status": "projected"` at `:911`; line 965 is `def _w3_execute`. | unchanged (intro note; `partial` #13) | `sed -n '837,911p' garbage_intel/api.py` and `sed -n '960,967p'`; report lines 13 and 60. |
| agent-29 | #19 Segredos em código — validar | Evidence says "no dedicated validate function after searching `iac_code_audit.py`, `data_governance.py`". `validate_k8s_manifest` exists at `iac_code_audit.py:704`. The claim is only true for *diff/history records*; as written it overstates the negative search result. | `partial` (unchanged) | `grep -n "def validate" garbage_intel/iac_code_audit.py` → `:704 def validate_k8s_manifest`; it validates k8s manifests, not diff/history payloads, so the status itself is sound. |
| agent-32 | intro tool note | "Schemathesis is **not** present anywhere in the repo" is literally false as a string search; the name occurs in `docs/implementation/BACKLOG_CLUSTERS.json:73923` (and 8 more), `FEATURE_STATUS.json:54739`, `STAGE01_AUDIT.md:883`. True in the intended sense: no import, dependency declaration or code. | `needs_research` (unchanged) | `grep -rni schemathesis --include="*.py" garbage_intel tools tests` → 0 matches; `grep -rni schemathesis docs` → backlog/audit docs only; no requirements/pyproject file exists. |
| agent-30 | #18 Sigma — detectar alterações regras e eventos (advisory) | `existing` rests solely on rule-side functions (`detect_field_renames`, `ruleset_drift`, `release_notes`, `diff_conversion`, `update_checklist`); no alert/event-side change detection is cited or apparent, while sibling rows #14/#16/#17 do cite alert functions (`list_alerts`, `compare_sensor_alerts`). Under the D10 precedent ("rule-side only" → `partial`) this is a candidate downgrade. | `partial` (recommended, low confidence) | `detection_lifecycle.py:3028,3432,2442,1362,3499` are all rule/package side; event-side functions are `:1687` `import_siem_alerts`, `:1745` `list_alerts`, `:1749` `alert_frequency`, `:3307` `compare_sensor_alerts` (comparison, not change history). |
| agent-31 | #1 Sigma — exportar regras e eventos (advisory) | `export_package__w3_18b` writes `manifest.json`, `rules.json`, `tests.json` only; no export of alerts/events is implemented or cited. Same rule-side-only pattern. | `partial` (recommended, low confidence) | `detection_lifecycle.py:4043-4090` (`export_package__w3_18b`), `:4161` (`export_package` dispatcher), `:1541` (`export_package__w3_18a`); no alert exporter in `detection_lifecycle.py`. |
| agent-31 | #3 Sigma — indexar regras e eventos (advisory) | `existing` is backed by the SQLite `sigma_rules` index (rules only). Alerts are stored in a JSON registry with dedup but no search index; "eventos" half is not indexed. | `partial` (recommended, low confidence) | `modules/sigma.py:152,186-199` (`load_package`: DELETE/executemany into `sigma_rules`/`sigma_meta`); `detection_lifecycle.py:1687` `import_siem_alerts` writes to a registry, no index. |
| agent-31 | #6 Sigma — verificar integridade regras e eventos (advisory) | `verify_detection_package` verifies declared SHA-256 of rule-package files; no integrity check exists for alerts/events. Same rule-side-only pattern. | `partial` (recommended, low confidence) | `detection_lifecycle.py:2493-2545` (`verify_detection_package` checks `manifest`/`files`/`rules`); `sigma_validator.py:504` `pin_ruleset` is a declaration only (`docs/SIGMA_VALIDATOR.md:114-116`). |

Checks that passed (no finding):

- **agent-29** — all 19 rows confirmed: `taxii.py:130/191/319` (inventory), `:222-316` (`pull` with
  `added_after`/`match[type]`, upsert by `modified`, pull status/by_type — no bundle diff / explain /
  push function), `attack.py:99/209/228/281/315/377/419/496`, `cti_export.py:369 build_stix`
  (bundle) and `:465-480` (STIX `report` object for *case* export only), `api.py:1392-1397` export
  route, `docs/ROADMAP.md:70-72` (bulk STIX import not delivered). All 6 `existing` rows (#6, #10,
  #11, #12, #13, #18) have real implementations: `scan_secrets`, `import_secret_reports`
  (`executed_tools=False`), `compare_secret_findings`, `findings_in_diff`, `security_pr_view`,
  `parse_git_diff`, `compare_helm_releases`. Cited tests exist at the stated lines
  (`test_w3_15b.py:256,264,276,294,314,419,438`; `test_feeds.py:77-88`; `test_cti_export.py:67,140`).
  Status counts 6 existing / 13 partial verified by row count.
- **agent-30** — all 12 AI/prompt capabilities are genuinely backlog-only: 0 matches for
  `prompt.*filter|garak|PyRIT|jailbreak|prompt_injection` in `garbage_intel/**/*.py`; `garak/PyRIT`
  appears only in `BACKLOG_CLUSTERS.json` and `FEATURE_STATUS.json`. Adjacent modules are different
  domains (`monitoring.py` schedules saved intel queries; `compare.py:79 compare_runs`;
  `validation.py` input validation; `llm.py:216-221` message budgeting; `reporting.py` case reports).
  Sigma `existing` rows #14–#18 map to real functions at the exact cited lines in
  `detection_lifecycle.py` (rule_state 1580, change_state 1619, alert_frequency 1749,
  compare_rule_asts 3891, compare_sensor_alerts 3307, parse_correlation_rule 901, etc.); #19's
  `partial` is justified (descriptive building blocks exist but no single explain operation).
  `api.py:601-602` confirms no `verify` op on the `iac-audit` routes (#1 partial).
- **agent-31** — Sigma #1–#6 and supply-chain #8–#18 `existing` rows map to real, tested functions
  at the exact cited lines (`export_package` 4161, `sigma_coverage_report` 2811,
  `verify_detection_package` 2493, `modules/sigma.py:152/228/248`, `sigma_validator.py:251/343`,
  `supply_chain.py:341,718,1141,1321,1371,1520,1547,1634,1731,1812,2268,2295,2710,2817,
  2958,3093,3130,3189,3204,3231,3306,3383,3421,3483,3560,3590`). #7 (acompanhar) and #19
  (TLS acompanhar) are correctly `partial`: `monitoring.py:243 expiry_warnings` only warns on
  certificate/domain expiry and the connector registry covers OSINT-style queries, not
  provenance or certificate chains; `modules/x509.py:1-6` explicitly "never validates a chain";
  `network_packets.py:1736 tls_certificates` only lists handshake certificates. #13's "no
  dedicated export" holds: `supply_chain.py` has only `Record.as_dict()` at `:186/:408/:1983`,
  and `cti_export.py`, `reporting.py`, `reverse_export.py`, `tools/evidence_export.py` export
  cases/evidence/binaries, not provenance records.
- **agent-32** — TLS #9 `existing` is genuine: `net_protocol_forensics.py:646/694`,
  `static_triage.py:2414/2543/2700` (the latter groups DER/PEM certificates by subject/issuer,
  emits `depth` and `ends_at_self_issued_anchor`, tested at `test_w3_17b.py:357`), plus
  `test_w3_11b.py:272`, `test_w3_07b.py:325`, `docs/W3_11B.md:36`, `docs/W3_17B.md:27`.
  #1/#5/#10/#11 `partial` claims match `x509.py:197` structural flags, `:1-6` limits,
  `net.py:342/566-629` verified handshake, `network_packets.py:1732 structural_valid`,
  `acquisition_workflow.py:838/908/977` (detached-signature verification,
  `unverified_offline`), `custody.py:74`, `test_w3_01b.py:217`, `test_intel_target.py:41,64`.
  API-testing #12–#19 `needs_research` is justified: no Schemathesis import/dependency, no
  OpenAPI/response parsing (`openapi` occurs only as `openAPIV3Schema` in `k8s_audit.py:2268`);
  adjacent `reliability_assurance.py:985,1001,1181` compares Python AST surfaces and static
  route tables, not specs or HTTP responses. #12 notes an authorized-target guardrail, which is
  the correct policy treatment for a future live flow.
- **Policy / duplicates** — no `rejected` status was warranted and none was used; the one
  potentially sensitive family (garak/PyRIT prompt security) is backlog-only and explicitly
  constrained to local/analyst-supplied data, while Schemathesis-based API testing is blocked
  pending an authorization guardrail. All four reports correctly found no duplicate pairs;
  the closest cross-report names are different domains/implementations (STIX bundles vs secret
  diffs; Sigma rules vs supply-chain provenance; X.509 chains vs OpenAPI responses).

## Commands run

| command | outcome |
| --- | --- |
| `git status --short` (start) | clean; later re-run showed only concurrent other agents' files (AGENT_LOG.md, history.md, corrections.json, debug-01/03/04/07/09/10.md). debug-08.md is the only file written by this agent. |
| `python3 -m compileall -q garbage_intel tests` | exit 0, no output |
| `python3 -m unittest tests.test_w3_15b tests.test_feeds tests.test_cti_export tests.test_intel_target -q` | `Ran 74 tests ... OK` (exit 0) |
| `python3 -m unittest tests.test_sigma_validator tests.test_w3_18a tests.test_w3_18b tests.test_w3_14a tests.test_w3_14b tests.test_w3_17b -q` | `Ran 195 tests ... OK` (exit 0) |
| `grep -n "^def "` over `taxii.py`, `attack.py`, `cti_export.py`, `iac_code_audit.py`, `code_iac_audit.py`, `detection_lifecycle.py`, `supply_chain.py`, `modules/sigma.py`, `sigma_validator.py`, `monitoring.py`, `intel.py`, `reliability_assurance.py`, `net_protocol_forensics.py`, `static_triage.py`, `net.py`, `network_packets.py`, `acquisition_workflow.py`, `reverse_export.py`, `tools/evidence_export.py` | every cited function located at the stated line; no missing implementations |
| `grep -rni "prompt.*filter\|garak\|PyRIT\|schemathesis\|openapi\|swagger"` over `garbage_intel/**/*.py`, `tools`, `tests`, `docs` | no prompt-security or API-conformance implementation; only backlog/audit-doc string hits |
| Python citation audit over all four reports (regex `path:line[-line]`, basename resolution) | 50/58/70/57 unique file references respectively; **0** missing files, **0** out-of-range or reversed line ranges; 41 path-qualified `line`+function pairs checked, **0** function/line mismatches |
| Targeted `sed -n` reads of every cited evidence block (TAXII pull/list, cti_export bundle/report, secret scan/compare/diff, Sigma lifecycle, supply-chain, x509/net/acquisition, docs ROADMAP/W3_15B/SIGMA_VALIDATOR/OPENARCHIVE) | all behavioural descriptions accurate except the specific defects listed in Findings |

## Summary

Checked 76 classifications across reports 29–32 (19 + 19 + 19 + 19). The substantive verdicts are
sound: 28 `existing`, 28 `partial`, 12 `planned`, 8 `needs_research` rows all reflect real code,
real gaps or genuinely backlog-only/tool-blocked families; no false `existing`, no false
`planned`, no duplicate-mark error and no security-policy violation was found. Nine issues were
recorded: five concrete evidence-citation defects (agent-30's 12 proposal-dump line pointers are
off by ten entries; agent-30's ASVS module name; agent-31's two `api.py:965` pointers; agent-29's
overstated "no validate function" search claim; agent-32's over-broad "Schemathesis absent from
the repo" wording) and four low-confidence advisory "rules-only" candidates (agent-30 #18;
agent-31 #1, #3, #6) that follow the correction precedent applied to YARA in D10. All 269 tests
run and both compile checks passed. **Stage 01 can proceed**; the citation fixes are editorial and
the four advisory downgrades require a policy decision, not a re-audit.
