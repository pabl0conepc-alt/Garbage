# R3 — Stage 01 (Fase C) classification coverage review

Reviewer: R3. Scope: `docs/implementation/FEATURE_STATUS.json`, `docs/implementation/BACKLOG_CLUSTERS.json`,
39 files in `.orchestra/input/clusters/`, 39 files in `.orchestra/results/stage01/`, plus the cited
source/test/doc evidence in the repository. Nothing outside this report file was modified.

## Verdict

**CONDITIONAL PASS — structural coverage is complete, but five consistency issues must be fixed
before Stage 02 consumes the queue.**

1. **Complete and internally consistent structure.** All 732 capabilities are present exactly once
   in `FEATURE_STATUS.json`, all 732 titles match `BACKLOG_CLUSTERS.json` and the 39 slices/classification
   reports, all 59,292 backlog IDs (1–59,292) map to exactly one capability (81 per capability, 61
   categories × 12 capabilities), every status is valid, and `counts` matches reality
   (partial 360 / planned 148 / existing 181 / needs_research 43).

2. **The 20 debug-corrected statuses were applied only to the consolidated JSON.** The 39
   classification files still carry the pre-correction status for exactly those 20 titles, so the
   audit trail and the consolidated artifact disagree on 20/732 rows (2.7%). This is one of the two
   failing checks in the final automated coverage run.

3. **Four of the 20 corrections have evidence that does not support the new status as written**
   (two do not state the gap that justifies `partial`, one carries the sibling row's reason, one has
   truncated evidence/notes) — see the second table under `## Misclassifications`.

4. **Seven capabilities are still false `existing`** (four Sigma "rules-and-events" rows and three
   in-memory `indexar` rows). Their debug advisories (D07/D08) were never applied to
   `FEATURE_STATUS.json` even though the same D10 "rule-side only → partial" precedent *was* applied
   to the four YARA rows. Recommended: downgrade all seven to `partial` (existing 181→174,
   partial 360→367).

5. **`debug_corrections_applied` is now stale/inconsistent.** At the first check run it was `20`,
   matching the 20 annotated rows; a concurrent agent changed it to `0` at 01:38 while the 20
   `[debug correction:]` annotations and all corrected statuses remained in place. The flag must be
   set back to 20 (or the annotations removed consistently) before the artifact is signed off.

No policy (`rejected`) classification is missing: all sampled and reviewed capabilities are
local/offline analysis of operator-supplied data.

## Coverage check results

Check script: `/home/pablo/garbage_review03_check.py` (written outside the repo because `/tmp/opencode`
returned `Cota da disco excedida`; it is read-only with respect to the repository). Command:

```
python3 /home/pablo/garbage_review03_check.py "/home/pablo/Documentos/Projeto Padrão/Garbage"
```

Result (final re-run at 01:38, after a concurrent edit to `FEATURE_STATUS.json`): **33 checks,
31 PASS, 2 FAIL**. The first run at 01:33 returned 32 PASS / 1 FAIL (only the status-agreement
failure); between the two runs another agent reset `debug_corrections_applied` from 20 to 0 while
leaving the 20 annotations and all 20 corrected statuses intact. Counts, titles, IDs, categories
and statuses were unchanged by that edit.

| Check | Result |
| --- | --- |
| `BACKLOG_CLUSTERS.json` has 732 capabilities; titles unique | PASS (732, 0 duplicates) |
| `FEATURE_STATUS.json` has 732 capabilities; keys unique | PASS (732, 0 duplicates) |
| FS keys == cluster titles (set) | PASS (0 missing, 0 extra) |
| 39 slice files / 39 classification files present | PASS |
| Slices contain 732 capability rows with unique titles, equal to cluster titles | PASS (0 missing, 0 extra) |
| Classification tables contain 732 rows with unique titles, equal to cluster titles | PASS (0 missing, 0 extra) |
| Slice ID ranges == classification ID ranges | PASS (0 mismatches) |
| Every capability has a valid status (FS and classification files) | PASS (only `existing`, `partial`, `planned`, `needs_research`) |
| Every capability has 81 backlog IDs; `proposal_count` == 81 | PASS (732/732) |
| Total backlog IDs == 59,292; no duplicates; cover 1–59,292; none out of range | PASS (0 gaps, 0 duplicates) |
| Cluster IDs == FS IDs (multiset); per-capability ranges match slices/clusters | PASS |
| `counts` == actual status counts; keys are the four used statuses | PASS |
| Per-category capability counts and proposal totals FS == BC (61 categories × 12) | PASS |
| `BACKLOG_CLUSTERS.meta` consistent (59,292 / 732 / 61) | PASS |
| `debug_corrections_applied` == 20 annotated rows | **FAIL — flag=0, annotated=20** (was PASS with flag=20 at the first run; concurrent reset) |
| `corrections.json` has 16 rules | PASS |
| **FS status == classification-file status for all titles** | **FAIL — 20 mismatches** |

The 20 mismatches are exactly the 20 debug-corrected rows (set equality verified): Artefatos Windows
— comparar Prefetch/Amcache/LNK; Cloud GCP — acompanhar IAM e recursos; Configuração segura —
acompanhar/correlacionar baselines; Metadados de rede — detectar alterações / verificar integridade
logs de protocolos; PCAP — exportar capturas de pacotes; SAST — comparar/detectar alterações/validar
AST e fluxos de código; Testes de API — indexar/inventariar/validar/verificar integridade OpenAPI e
respostas; Transparência — validar/verificar integridade provas de logs; YARA —
comparar/detectar alterações/inventariar/validar regras e correspondências. No other row diverges.

## Spot-check results

Reproducible sample: `random.seed(3); random.sample(sorted(titles), 20)`. The cited `path:line`
references were dumped with `/home/pablo/garbage_spotcheck_dump.py` and read back from the repository;
negative-search claims were re-tested with targeted `grep`s.

| # | Sampled capability | FS status | Evidence actually checked | Result |
| --- | --- | --- | --- | --- |
| 1 | Gestão de vulnerabilidades — correlacionar achados e exceções | existing | `vuln_lifecycle.py:536,737,949`; `vuln_context.py:1310,1374`; `W3_13A/B.md`; `test_w3_13b.py` | Confirmed (real, tested correlation). Citation defect: `DependencyMap.paths` cited at `:544` is a docstring inside `build_dependency_map`; real def at `:508` (D04, still unfixed). |
| 2 | Testes de API — exportar OpenAPI e respostas | needs_research | `reporting.py:234,390,659` generic case serializers only; no OpenAPI parser | Confirmed |
| 3 | Segurança de IA — explicar prompts e filtros | planned | no prompt/filter code; backlog-only | Confirmed (dump line `:20928` is off by ten entries → `:20938`, D08) |
| 4 | DAST — classificar respostas HTTP | partial | `web_fingerprint.py:167,181`; `test_intel_target.py:87-122`; `net_protocol_forensics.py:1330` | Confirmed (HTTP-header/flow classification, no DAST/ZAP intake) |
| 5 | MISP — exportar eventos e taxonomias | partial | `cti_export.py:500` `build_misp`; `:327` `_misp_distribution`; `:491` `_MISP_TYPES`; `reporting.py:234,856` | Confirmed (exports a case *into* MISP, not MISP events into the nine formats) |
| 6 | Threat modeling — exportar limites de confiança | planned | no trust-boundary exporter; `cti_export.py` is STIX/MISP/IOC only | Confirmed |
| 7 | Resposta endpoint — explicar artefatos e consultas VQL | needs_research | no VQL implementation; only backlog/docs hits | Confirmed |
| 8 | Transparência — detectar alterações provas de logs | needs_research | `custody.py:74`, `deletion_audit.py:323`, `test_deletion_audit.py:139` — local chains only | Confirmed |
| 9 | TLS — exportar cadeias X.509 | partial | generic serializers; no PEM/DER chain exporter found | Confirmed |
| 10 | Carving — gerar relatório blocos e assinaturas | planned | `file_intel.py:1653-1662` limitation text only | Confirmed |
| 11 | Threat modeling — indexar limites de confiança | planned | no trust-boundary index; FTS5 covers case records | Confirmed |
| 12 | Artefatos Windows — classificar Prefetch/Amcache/LNK | partial | `windows_forensics.py:507,899,1398` parsers; `:325` other domain | Confirmed (format labels only, no taxonomy) |
| 13 | Resposta endpoint — acompanhar artefatos e consultas VQL | needs_research | VQL/Velociraptor only in backlog lines 17–18 | Confirmed |
| 14 | IAM organizacional — classificar roles e permissões | existing | `cloud_audit.py:448`; `cloud_posture.py:529,3309,2762,4260`; `supply_chain.py:2188`; cited tests | Confirmed |
| 15 | Sigma — acompanhar regras e eventos | existing | `detection_lifecycle.py:1580,1619,1745,1749,1836,1798`; `test_w3_18a.py:283,348` | Confirmed — both rule state and alert/event sides are present, so this is **not** one of the rules-only advisories |
| 16 | Firmware — verificar integridade partições e strings | partial | `partition_tables.py:386,463-467,493-499`; `file_intel.py:1633-1639` | Confirmed (GPT/MBR CRC + file hashes, no firmware-scoped check) |
| 17 | E-mail — detectar alterações EML/MIME/cabeçalhos | partial | `mailboxes.py:330,271,292-304`; `email_analysis.py:242`; `test_w3_08b.py:325` | Confirmed (single-message hints, no A/B diff) |
| 18 | Resposta endpoint — classificar artefatos e consultas VQL | needs_research | `static_triage.py:406` `classify_strings` is FLOSS, not VQL | Confirmed |
| 19 | Segurança de IA — classificar prompts e filtros | planned | no prompt taxonomy; backlog-only | Confirmed (ASVS mapper misnamed as `code_iac_audit.py`; real module `iac_code_audit.py:1884`, D08) |
| 20 | Segurança de IA — validar prompts e filtros | planned | `validation.py` generic input validation; backlog-only | Confirmed |

**Spot-check outcome: 20/20 statuses confirmed.** Evidence-quality defects found inside the sample:
rows 1, 3 and 19 (above), plus the missing propagation of the debug fixes into the classification
reports. No sampled `existing` was backed by a similar-name-only function, and no sampled
`planned`/`needs_research` had a hidden implementation.

## Misclassifications

Still misclassified as false `existing` (all seven keep their original `existing` status in
`FEATURE_STATUS.json`, with evidence covering only one half of the capability or only in-memory
state). Recommended status for all: **`partial`**.

| Capability | Current | Corrected | Evidence / reason | Debug origin |
| --- | --- | --- | --- | --- |
| Sigma — detectar alterações regras e eventos | existing | **partial** | Evidence cites only rule-side `detect_field_renames` (`detection_lifecycle.py:3028`), `ruleset_drift` (`:3432`), `release_notes` (`:2442`), `diff_conversion` (`:1362`), `update_checklist` (`:3499`). No alert/event change-history detector; event functions `import_siem_alerts` (`:1687`), `list_alerts` (`:1745`), `alert_frequency` (`:1749`), `compare_sensor_alerts` (`:3307`) do not track changes. Same "rule-side only" gap that downgraded YARA to partial. | D08 advisory (agent-30 #18) |
| Sigma — exportar regras e eventos | existing | **partial** | `export_package__w3_18b` (`:4043-4090`) writes `manifest.json`, `rules.json`, `tests.json` only (verified by reading the function); `export_package` (`:4161`) dispatches the rule packages. No alert/event exporter exists. | D08 advisory (agent-31 #1) |
| Sigma — indexar regras e eventos | existing | **partial** | `modules/sigma.py:187-199` inserts into SQLite `sigma_rules`/`sigma_meta` (rules only); alerts go to a JSON registry via `import_siem_alerts` (`:1687`) with dedup but no search index. | D08 advisory (agent-31 #3) |
| Sigma — verificar integridade regras e eventos | existing | **partial** | `verify_detection_package` (`:2493`) checks declared SHA-256 of rule-package files/manifest; no integrity check for alerts/events. `sigma_validator.pin_ruleset:504` is a declaration only. | D08 advisory (agent-31 #6) |
| Postura cloud — indexar configurações e auditoria | existing | **partial** | Evidence is loaders/normalizers (`cloud_posture.py:955,4803,4901`); `query_audit_trail` (`:5253`) is explicitly "in-memory period/operation queries over an exported trail". No persisted/serialized index. Consistent with PCAP/Executáveis `indexar` = partial. | D07 advisory (agent-26 #2) |
| SBOM CycloneDX — indexar componentes e dependências | existing | **partial** | `build_component_index` (`supply_chain.py:3560`) builds an in-memory `dict`/tuple of reused components; no persisted index. | D07 advisory (agent-27 #19) |
| SBOM SPDX — indexar pacotes e relações | existing | **partial** | Same in-memory `build_component_index` (`:3560`); `import_spdx_json` (`sbom.py:808`) is a loader, not a queryable index. | D07 advisory (agent-28 #12) |

Debug-corrected capabilities whose current evidence does **not** support the new status as written
(status is retained; evidence must be rewritten, not the status reverted except where noted):

| Capability | Applied status | Problem with evidence | Required fix |
| --- | --- | --- | --- |
| Artefatos Windows — comparar Prefetch/Amcache/LNK | partial (from existing) | Evidence still reads like the old `existing`: `windows_forensics.py:630` compares Prefetch paths with an *executable inventory*, `:1635` diffs two copies of the *same* hive; notes say "Tested comparisons of Prefetch inventories and Amcache hives". Nothing in the evidence states that no function compares Prefetch, Amcache and LNK against one another — the only support for `partial` is the bracketed debug annotation. | Add the negative finding (grep for `prefetch.*amcache`, `amcache.*lnk`, `prefetch.*lnk` → only PLASO preset/API string) to evidence/notes. Under a strict cross-artifact reading the status would be `planned` (D01 caveat). |
| PCAP — exportar capturas de pacotes | partial (from existing) | Evidence lists `export_flow_metadata` (flow metadata CSV/JSON/Parquet), `build_sanitized_capture` (synthetic test-PCAP generator) and `mask_private_addresses`; notes claim "no raw-byte pass-through needed since input bytes are already held by the caller". D07 found that no function exports the analyst-supplied capture bytes and called the evidence mischaracterized. As written the evidence supports `existing`, not `partial`. | Replace the note with the D07 finding; state explicitly that there is no capture-byte export path (`write_pcap`-style grep = 0) and that only metadata/synthetic samples are produced. |
| Metadados de rede — detectar alterações logs de protocolos | partial (from existing) | Bracket reason is the *sibling integrity row's* rationale ("hash recorded but not verified"); D06's actual reason was that agent-21 #19 cites the same `compare_captures` for the same subject and marks it `partial`, so identical evidence cannot yield both `existing` and `partial`. | Replace the copied reason with the cross-report-consistency rationale. |
| Testes de API — indexar OpenAPI e respostas | needs_research (from planned) | Evidence string truncates mid-token ("... for `schemathesis"), and `notes` is literally just `openapi` plus the debug annotation. The new status rests on an unusable evidence record. | Restore the full negative-search rationale (no Schemathesis import/dependency, stdlib-only design, licence/availability unresolved offline). |

Other evidence defects that do not change status but were left unpropagated from the debug reports:
`DependencyMap.paths` cited at `vuln_lifecycle.py:544` (real def `:508`, D04); Segurança de IA
proposal-dump line pointers off by ten entries (D08); ASVS mapper attributed to
`code_iac_audit.py` instead of `iac_code_audit.py:1884` (D08); `Executáveis — indexar ELF/PE/Mach-O`
still asserts "FTS5 does not index file/binary analyses" although `SEARCH_SOURCES` at
`db.py:1091-1098` includes `files`/`file_analyses` (D03 — partial may stand but the premise is false);
`Áudio — classificar streams e espectrogramas` still claims "agent 39 already audited FFmpeg
availability/licensing" (D10 — unsupported).

## Verification commands

All commands were run from `/home/pablo/Documentos/Projeto Padrão/Garbage`; no source, docs, tests
or git index were modified.

1. `python3 /home/pablo/garbage_review03_check.py "/home/pablo/Documentos/Projeto Padrão/Garbage"` — first run: 33 checks, 32 PASS, 1 FAIL (status agreement, 20 rows); final re-run: 31 PASS, 2 FAIL (status agreement + `debug_corrections_applied` flag reset concurrently). Prints the 20 corrected titles and all counts.
2. `python3 -c "import json,random; fs=json.load(open('docs/implementation/FEATURE_STATUS.json')); caps=fs['capabilities']; titles=sorted(caps); random.seed(3); sample=random.sample(titles,20); ..."` — reproducible 20-capability sample with status/evidence/notes (seed 3).
3. `python3 /home/pablo/garbage_spotcheck_dump.py > /home/pablo/spotcheck_dump.txt` — dumps every cited `file:line` from the 20 samples with the real source lines (258 lines, then read in full).
4. `python3 -c "..."` set-equality check — confirmed the 20 classification/FS status mismatches are exactly the 20 `[debug correction:]` rows, `sum(counts)==732`, and all 61 categories have 12 capabilities.
5. `grep -nE '^def (detect_field_renames|ruleset_drift|release_notes|diff_conversion|update_checklist|import_siem_alerts|list_alerts|alert_frequency|compare_sensor_alerts|export_package|export_package__w3_18a|export_package__w3_18b|verify_detection_package)\b' garbage_intel/detection_lifecycle.py` — located all 12 Sigma functions at the cited lines.
6. `grep -nE 'sigma_rules|sigma_meta|alert' garbage_intel/modules/sigma.py | head -25` — rules-only SQLite index; alerts absent from the index.
7. `sed -n '4043,4095p' garbage_intel/detection_lifecycle.py` — `export_package__w3_18b` writes manifest/rules/tests only.
8. `grep -nE '^def (build_component_index|query_audit_trail|load_config_report|normalize_cloud_findings|load_cspm_results)\b' garbage_intel/supply_chain.py garbage_intel/cloud_posture.py` and `sed -n '3560,3585p' garbage_intel/supply_chain.py`, `sed -n '5253,5272p' garbage_intel/cloud_posture.py` — in-memory indexes/queries.
9. `sed -n '320,332p' garbage_intel/cti_export.py`, `sed -n '485,505p' garbage_intel/cti_export.py`, `grep -RInE 'cert_chain|x509.*export|export.*x509|pem.*bundle|write.*pem' garbage_intel tools web` — MISP helpers and absence of X.509 chain export.
10. `cat .orchestra/results/stage01/corrections.json`, `debug-01.md … debug-10.md` — traced which debug recommendations were applied.

## Recommendation

Accept the structural coverage (732/732 capabilities, 59,292/59,292 IDs, 61 categories, valid statuses,
consistent counts) but do not close Stage 01 until the following are done:

1. **Apply the seven unapplied downgrades** in the first Misclassifications table (`existing` →
   `partial`): four Sigma "regras e eventos" rows and three `indexar` rows. This harmonises them with
   the D10 precedent already applied to YARA and with the `partial` standard for `indexar` used by
   PCAP and Executáveis. Regenerate `FEATURE_STATUS.json` (existing 181→174, partial 360→367) and the
   MASTER_ROADMAP YARA/Sigma/index groups.
2. **Rewrite the four evidence/notes records** in the second table so each new status is justified by
   the evidence itself rather than by a bracket annotation.
3. **Synchronise the audit trail**: either patch the 20 corrected rows in the 39 classification
   files or add an explicit `correction-applied` pointer in each affected report so the 39 reports
   and `FEATURE_STATUS.json` no longer disagree.
4. **Propagate the remaining citation fixes** from D03/D04/D08/D10 listed above; they do not change
   status but several are the only evidence supporting a `partial` verdict.
5. Restore `debug_corrections_applied` to 20 (or strip the 20 annotations consistently) so the flag
   matches the consolidated artifact; the concurrent reset to 0 is a metadata regression.
6. Re-run command 1 and require 33/33 PASS plus a refreshed set-equality check after regeneration.
