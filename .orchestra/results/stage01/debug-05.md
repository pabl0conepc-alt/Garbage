# Stage 01 — debug agent D05 verification (slices 17–20, reports 17–20)

Scope: independent spot-check of 76 classifications across
`agent-17-classification.md`, `agent-18-classification.md`,
`agent-19-classification.md`, `agent-20-classification.md`. For each cited
`file:line` I opened the file and checked that the named symbol is really defined
there (not merely mentioned in an `__all__` list, docstring or string literal),
then cross-checked tests, duplicate marks and policy grounds.

## Verdict

**issues found** — all issues are evidence/citation defects; **no status reversal is
warranted**. I found no false `existing` (every `existing` capability has a direct,
tested implementation on the exact domain), no false `planned` (git-fsck object/ref/
pack handling, an Nmap-XML parser, an osquery/Fleet host explainer/correlator and a
licence declaration↔text linker genuinely do not exist), no wrong duplicate marks,
and no policy violation. Stage 01 **can proceed** once the evidence citations listed
below are corrected.

## Findings

| report | capability | problem | corrected status | evidence |
| --- | --- | --- | --- | --- |
| agent-18 | Inventário endpoint — explicar hosts e inventário (`planned`) | Cites `garbage_intel/modules/indicator_tools.py:274` `describe_value`, but no `describe_value` exists anywhere in source. The real function is `inspect_value` (`def` at `:273`, docstring at `:274`) and it describes an indicator, not a host. Status is still `planned` (no host explainer), but one of the two "nearest" evidence items is invalid. | `planned` (unchanged) | `grep -rn "describe_value" garbage_intel tools web tests` → 0 hits; `grep -nE "^def .*(inspect_value)" ...` → `indicator_tools.py:273`. A repo-wide backticked-identifier check flagged `describe_value` as the only fabricated symbol in the four reports. |
| agent-18 | Inventário endpoint — classificar hosts e inventário (`partial`) | `macos_inventory.py:74` `classify_findings` and `:53` `classify_metadata_name` point at entries in the module's `__all__` string list, not at definitions. | `partial` (unchanged) | `:74` is `"classify_findings",`; `:53` is `"classify_metadata_name",`. Actual defs: `:2064` and `:515`. |
| agent-18 | Inventário endpoint — comparar hosts e inventário (`partial`) | `macos_inventory.py:51`, `:61`, `:66` cite `__all__` strings, not implementations. | `partial` (unchanged) | `:51` `"compare_firmware_inventories",`, `:61` `"compare_tcc_snapshots",`, `:66` `"compare_code_signatures",`; actual defs `:391`, `:1106`, `:1505`. |
| agent-18 | Inventário endpoint — detectar alterações hosts e inventário (`partial`) | `macos_inventory.py:51/61/66/71` again cite `__all__` strings rather than the compared functions. | `partial` (unchanged) | `:71` is `"compare_file_sharing",`; actual def `:1895` (others as above). Conclusion (only macOS-artifact diffs, no osquery/Fleet diff) still holds. |
| agent-18 | Inventário endpoint — gerar relatório hosts e inventário (`partial`) | `macos_inventory.py:73` `artifact_completeness_profile` cites an `__all__` entry. | `partial` (unchanged) | `:73` is `"artifact_completeness_profile",`; actual def `:2000`. |
| agent-18 | Inventário endpoint — validar hosts e inventário (`partial`) | `macos_inventory.py:78`/`:79` `validate_synthetic_fixtures`/`parser_compatibility_report` cite `__all__` entries. | `partial` (unchanged) | Actual defs `:2191` and `:2231`; both are fixture/parser self-tests, not host-schema validation, so `partial` remains correct. |
| agent-19 | Kubernetes — gerar relatório objetos e RBAC (`existing`) | Cites a **non-existent** test file `tests/test_w10_gap_10b.py`; `docs/W3_10B.md` and `tests/test_w3_10b.py` do exist. | `existing` (unchanged) | `tests/` contains `test_w10_gap_10a.py` but no `test_w10_gap_10b.py`. Real evidence in `tests/test_w3_10b.py:446` (`helm_release_report`), `:843` (`secret_rotation_report`), `:939` (`collection_checklist`); the `existing` verdict is independently supported. |
| agent-19 | Kubernetes — validar objetos e RBAC (`existing`) | Cites `tests/test_w3_14b.py` as the test for `validate_k8s_manifest`; that file contains no such test. | `existing` (unchanged) | Actual tests are `tests/test_w3_15b.py:107-120`; `grep -rn "validate_k8s_manifest" tests` confirms. `K8S_SCHEMAS` at `iac_code_audit.py:689-690` includes `Role`/`RoleBinding`, so `existing` is correct. |

Minor citation drift, not tabled (no status impact): agent-18 and agent-19 both cite
`cloud_native_audit.py:1928` for RBAC `User` redaction — `:1928` is the `def _subjects`
line, the actual `name = "<redacted>"` is at `:1937`; agent-19 cites
`unix_artifacts.py:374` for `parse_auth_log` whose `def` is at `:371` (`:374` is its
docstring); agent-17's header says `grep fsck` matches "only" `BACKLOG_CLUSTERS.json`
and the proposal dump, but it also matches `FEATURE_STATUS.json`, `STAGE01_AUDIT.md`,
slices 16/17 and `.orchestra` files — importantly, **no Python/JS source**, so the
conclusion stands.

## Commands run

1. `python3` citation checker over all four reports — 77 `file:line` + symbol citations
   checked with a ±6-line window → 1 mismatch (`describe_value`, symbol absent repo-wide).
   All `file:line` ranges were in bounds; all other cited symbols were present.
2. `python3` stricter checker (requires the cited line to be the actual `def`/`class`)
   → 5 `__all__`-list citations in agent-18, 1 constant-assignment citation
   (`KNOWN_SPDX_IDS:117`, benign) and 1 docstring offset in agent-19.
3. `grep -rniE "fsck|nmaprun|parse_nmap|nmap" garbage_intel tools web tests --include="*.py" --include="*.js" --include="*.ts"`
   → no git-integrity/Nmap-XML code; only "unmapped" substrings and
   `tool="nmap"` at `tests/test_w3_15b.py:312`. `grep -rlI fsck --exclude-dir=.git .`
   → docs/backlog only, no source.
4. `grep -nE "^def (rbac_changes|compare_rbac|broad_cluster_bindings|pod_security_admission|mutable_tag_findings)" garbage_intel/cloud_native_audit.py`
   → `1954`, `2083`, `2025`, `2287`, `928` — all agent-18 `existing` citations exact.
   Same check for the 16 `existing`-evidence functions cited by agent-19 → all exact.
5. Test-existence sweep of `tests/**` and `docs/**` citations in the four reports
   → one missing file: agent-19's `tests/test_w10_gap_10b.py`.
6. `grep -n` of `macos_inventory.py` `__all__` block and definition lines
   → confirmed the five miscited line numbers listed in the table.
7. `python3 -m compileall -q garbage_intel tests` → **exit 0** (no syntax errors).
8. `python3 -m unittest -q tests.test_w10_gap_10a tests.test_w3_14a tests.test_w3_14b tests.test_w3_15b tests.test_linux_artifacts`
   → **Ran 136 tests ... OK** (exit 0); covers the RBAC and licence functions
   underlying every `existing` verdict in agent-18/19.
9. Policy spot-check: `README.md:56-59` ("no person or username search"),
   `docs/CATALOGO_FERRAMENTAS.md:46` (active scanning only behind
   `intel.allow_target_contact`), `unix_artifacts.py:1-13` (no cross-system account/
   person/host enrichment), `cloud_native_audit.py:1937` (RBAC `User` names redacted),
   `macos_inventory.py:1791-1820` (MDM user fields dropped, device IDs masked), plus
   the 9 safe proposal templates in the backlog dump → no capability in these four
   slices needs `rejected`.

## Summary

- **Classifications checked:** 76 (agent-17: 19; agent-18: 19; agent-19: 19;
  agent-20: 19). Status counts: `existing` 10, `partial` 43, `planned` 23,
  `rejected` 0, `needs_research` 0.
- **Cross-report consistency:** 0 duplicate capability names. Domain/verb coverage
  is complete and non-overlapping: Integridade Git 8, Inventário de serviços 12
  (11 in agent-17 + "verificar integridade" in agent-18), Inventário endpoint 12,
  Kubernetes 12 (6 in agent-18 + 6 in agent-19), Licenças 12, Linux forensics 12
  ("acompanhar" in agent-19 + 11 in agent-20), MISP 8. Duplicate marks are correct.
- **Issues found:** 8 table findings — 6 in agent-18 (`__all__` lines used as
  implementation evidence, plus one fabricated `describe_value`), 2 in agent-19
  (missing test file, wrong test file). All are evidence-quality defects; **no
  corrected status differs from the reported status**.
- **Policy:** no viable capability in these slices involves people/username search,
  unauthorized access, exploitation, stealth collection or credential theft; the
  redaction and offline/authorization guardrails cited by the reports are real.
- **Stage 01 can proceed.** The classifications are substantively sound and the
  code compiles and its relevant tests pass; only the cited line/test references
  need repair before the results are published downstream.
