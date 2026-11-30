# Stage 01 — debug agent D01 verification (reports 01–04)

Scope: `.orchestra/results/stage01/agent-01-classification.md`, `agent-02-classification.md`,
`agent-03-classification.md`, `agent-04-classification.md` (19 capabilities each, 76 total).
Cross-checked against `.orchestra/input/clusters/stage01-slice-0{1..4}.md` and the cited
source/docs/tests. Nothing outside this report was modified.

## Verdict

**Issues found** — 1 definite false `existing` status, 2 incorrect evidence line citations,
and 1 advisory duplicate-mark gap. No policy violations were found: every capability in these
four slices is local/offline analysis of operator-supplied data, with no people/username search,
unauthorized access, exploitation, stealth collection or credential theft. The status error is
localized to agent-01 #15; after that correction Stage 01 can proceed.

## Findings

| report | capability | problem | corrected status | evidence |
| --- | --- | --- | --- | --- |
| agent-01 | #15 Artefatos Windows — comparar Prefetch/Amcache/LNK (`existing`) | **False `existing` — similar name, different behavior.** `compare_prefetch_inventory` compares Prefetch paths with an *executable inventory*, and `compare_hive_snapshots` diffs *two copies of the same registry hive*. Neither compares Prefetch, Amcache and LNK against one another, and no function in the codebase joins the three artifact types. Also inconsistent with agent-02 #3/#4, which mark the same parsers `partial` because of the high-severity fabricated-reference bug. | `partial` (would be `planned` only if the verb is read strictly as cross-artifact comparison) | `garbage_intel/windows_forensics.py:630` — `compare_prefetch_inventory(prefetch, executables)`, docstring "Compare Prefetch paths with an executable inventory from the same image"; `:1635` — `compare_hive_snapshots(before, after, ...)`, docstring "Diff two authorized copies of the same registry hive"; grep over `garbage_intel/**/*.py` for `prefetch.*amcache`, `amcache.*lnk`, `prefetch.*lnk` returned only `temporal_hunt.py:110` (PLASO preset list) and the API route string at `api.py:541`; `docs/W4_AUDIT_02.md:30` (Alta: Prefetch offsets fabricate references). |
| agent-02 | #3 Artefatos Windows — inventariar Prefetch/Amcache/LNK (`partial`) | Incorrect evidence line for `parse_lnk`: cited `:1477` is a `"format": "lnk"` dict literal inside parser output, not the function definition. The function exists, so the status stands, but the citation does not point at the implementation. | `partial` (unchanged) | `garbage_intel/windows_forensics.py:1398` is `def parse_lnk(data: bytes) -> dict[str, Any]`; `:1477` is `    "format": "lnk",`. Agent-01 #14 correctly cites `:1398`. |
| agent-01 | #10 Anomalias — inventariar séries temporais (`partial`) | Cited lines `temporal_hunt.py:38-59` are the module `__all__` name list, not implementations of `import_plaso_timeline`, `import_timesketch_results` or `record_parser_versions`. Status is still correct, but the cited lines do not show the claimed functions. | `partial` (unchanged) | `garbage_intel/temporal_hunt.py:38-59` = `__all__ = [...]`; real definitions at `:1045`, `:1159`, `:1282`. |
| agent-03 | #1 CI/CD — comparar workflows e pipelines / #10 CI/CD — verificar integridade workflows e pipelines (both `partial`) | Advisory: both rows rest their `partial` status on the same primitives (`compare_pinned_action_sha` plus per-file sha256 in `_workflow_file`) and cite the same test block. No separate integrity implementation is identified. Either #10 should be marked `duplicate-of #1` (as done elsewhere in these reports for identical primitives) or the evidence should be differentiated. Low confidence — the verbs are conceptually distinct, so this is a review request, not a confirmed error. | #10 `partial` pending review | `garbage_intel/supply_chain.py:2268-2293`; `tests/test_w3_14b.py:89-96` (`test_g0679_compare_pinned_action_sha`) cited in both rows; `compare_pinned_action_sha` docstring: "compara dois SHAs *fornecidos*; não consulta o fornecedor". |

Checks that passed (no finding):

- All other `existing` rows have real implementations at the cited lines: agent-01 #3
  (`compare_timelines` at `temporal_hunt.py:1067`, `compare_task_periodicity` at `:622`), #4
  (`group_by_temporal_signature` at `:1459`, `detect_frequency_shifts` at `:543`), #5
  (`analyze_timestamp_anomalies` at `static_triage.py:1209` and `malware_triage.py:1168`);
  agent-03 #8 (`catalog_ci_workflows` at `supply_chain.py:2295`), #9 (`analyze_ci_workflow` at
  `iac_code_audit.py:1678`, `analyze_workflow_permissions` at `supply_chain.py:2188`,
  `check_ci_config` at `reliability_assurance.py:647`), #13/#15 (`compare_capa` at
  `capa_import.py:321`); agent-04 #1 (`import_floss_json` at `static_triage.py:261`,
  `signature_inventory` at `:2414`, `static_indicator_catalog` at `:4408`,
  `yara_rule_metadata` at `:4081`), #2 (`validate_yara_for_bulk` at `:4182`,
  `check_parser_false_positives` at `:4639`, `compare_scanner_results` at `:4315`,
  `header_size_consistency` at `:3051`), #17/#18 (`compare_config_baseline` at
  `cloud_posture.py:1018`, `check_key_rotation` at `:1367`, `audit_s3_buckets` at `:751`,
  `audit_security_groups` at `:1426`, `map_cis_controls` at `:4688`, `normalize_cloud_findings`
  at `:4901`).
- No false `planned`: searched `garbage_intel/**` for exporters/report builders/indexers
  matching the planned capabilities (e.g. CAPA, schema/grants, carving, Windows artifacts) and
  found none (`export_secret_findings` in `iac_code_audit.py:1430` is a secret-findings adapter,
  not a CI/CD-workflow exporter; `parse_srum_export` is a reader, not an exporter).
- Duplicate marks verified: agent-02 #10 = #8 (both `schema_audit._differences`), agent-03
  #7 = #8 (both `catalog_ci_workflows`), agent-03 #15 = #13 (both `compare_capa`), agent-04
  #8 = #6 (both `acquisition_ops.compare_image_blocks`). No wrong duplicate marks.
- No repeated capability names across the four slices (the slices partition the capability
  list), and no cross-report contradictions about shared infrastructure: `monitoring.py`
  scheduling saved intel queries only is stated consistently in agent-01 #13, agent-02 #6,
  agent-03 #11 and agent-04 #4/#16, and is confirmed at `monitoring.py:146/262` and
  `README.md:32`.
- Policy check: no capability in slices 01–04 involves people, usernames, profile correlation,
  unauthorized access, third-party exploitation, stealth collection or credential theft.
  `README.md:56-58` puts people explicitly out of scope, and the cited modules contain only
  disclaimers or redaction logic (`windows_forensics.py:514/1205/1403`,
  `cloud_posture.py:2592`). No `rejected` status was warranted.

## Commands run

1. `python3 -m compileall -q garbage_intel tests` → exit `0` (no syntax errors).
2. `python3 -m unittest tests/test_capa_import.py tests/test_w3_19b.py tests/test_w3_03a.py -q`
   → `Ran 57 tests in 0.798s — OK`.
3. `python3 -m unittest tests/test_w3_14b.py tests/test_w3_15b.py tests/test_schema_audit.py tests/test_w3_09a.py -q`
   → `Ran 125 tests in 27.335s — OK`.
4. `grep -rniE "import sklearn|scikit-learn|from autopsy|import autopsy|actionlint|zizmor|bulk_extractor|foremost|prowler|scoutsuite" garbage_intel --include='*.py'`
   → no matches (reference tools are indeed inspiration only, as all four reports claim).
5. Symbol spot-check loop with `sed -n '<line>p'` over ~40 cited `file:line` pairs in
   `temporal_hunt.py`, `static_triage.py`, `malware_triage.py`, `windows_forensics.py`,
   `capa_import.py`, `schema_audit.py`, `supply_chain.py`, `iac_code_audit.py`,
   `cloud_posture.py`, `reverse_static.py`, `reliability_assurance.py`, `monitoring.py`,
   `validation.py`, `api.py`, plus `grep -n '^def ...'` for function definitions. This found the
   two citation errors and the false `existing` above; all other sampled citations resolved to
   the named function or the documented behavior.

## Summary

76 classifications were checked (4 reports × 19 capabilities). Result: 1 confirmed status
error (agent-01 #15 `existing` → `partial`: the cited functions compare Prefetch↔executables
and two hive snapshots, never Prefetch/Amcache/LNK against each other), 2 evidence-location
errors that do not change status (agent-01 #10, agent-02 #3), and 1 advisory duplicate-mark
gap (agent-03 #1/#10). No false `planned`, no wrong duplicate marks, no missing policy
rejections, and compileall plus 182 targeted tests passed. Stage 01 can proceed once agent-01
#15 is corrected to `partial` and the two line citations are fixed; the remaining advisory can
be resolved by the consolidation step without blocking later stages.
