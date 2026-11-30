# Stage 01 — debug agent D04 verification (slices 13–16)

Scope: independently verified the four classification reports for agents 13, 14, 15 and 16
(76 capabilities in total). Method: opened the cited source files/lines and read actual function
bodies, checked cited doc/test files exist, searched for implementations that could have been
missed by `planned` claims, cross-checked capability names/ID ranges across the four reports, and
ran local verification commands. No source, doc, test or git index was modified.

## Verdict

**Issues found (minor only) — no classification change required.** All 76 capabilities received
exactly one valid status; every `existing` status is backed by a real, inspected implementation
(not a similar name), every `planned` status was confirmed by negative searches, no duplicate was
missed or wrongly asserted, and no capability marked viable involves people/username search,
unauthorised access, exploitation, stealth collection or credential theft. Four evidence citations
point to the wrong line/file (the functions themselves exist), and one cross-report overlap
deserves a consistency note. Stage 01 can proceed; the below are evidence-hygiene fixes, not
classification errors.

## Findings

| Report | Capability | Problem | Corrected status | Evidence |
|---|---|---|---|---|
| agent-13 | #16 Gestão de vulnerabilidades — correlacionar achados e exceções | Wrong line number: `DependencyMap.paths` cited at `garbage_intel/vuln_lifecycle.py:544`; line 544 is inside `build_dependency_map`, the method is defined at `:508`. Status is unaffected (method exists). | `existing` (unchanged) | `sed -n '495,560p' garbage_intel/vuln_lifecycle.py`: `def paths(...)` at line 508 with bounded DFS; `:536 def build_dependency_map`. |
| agent-14 | #8 Git e histórico — comparar commits, branches, tags e diffs | Wrong file attribute: `compare_findings` cited as `garbage_intel/iac_code_audit.py:733`; the function is in `garbage_intel/code_iac_audit.py:733`. (Sibling citation `iac_code_audit.py:785 compare_helm_releases` is correct.) Status unaffected. | `partial` (unchanged) | `grep -rn "def compare_findings" garbage_intel/` → `garbage_intel/code_iac_audit.py:733`; line 733 of `iac_code_audit.py` has unrelated code. |
| agent-14 | #10 Git e histórico — detectar alterações commits, branches, tags e diffs | Wrong file attribute: `detect_moved_duplicates` cited as `garbage_intel/iac_code_audit.py:660`; the function is in `garbage_intel/code_iac_audit.py:660`. (The other three citations in this row — `parse_git_diff:1996`, `findings_in_diff:2072`, `security_pr_view:1936` — are correct in `iac_code_audit.py`.) Status unaffected. | `partial` (unchanged) | `grep -rn "def detect_moved_duplicates" garbage_intel/` → `garbage_intel/code_iac_audit.py:660`. |
| agent-16 | #12 IaC — indexar Terraform e Kubernetes YAML | Wrong line number: `_ident` cited at `garbage_intel/k8s_audit.py:488`; line 488 is `def _name`, `_ident` is defined at `:506`. Status unaffected (function exists, returns kind/name/namespace/label identity dicts). | `partial` (unchanged) | `sed -n '480,515p' garbage_intel/k8s_audit.py`: `def _ident` at line 506. |
| agent-14 ↔ agent-15 (cross-report) | agent-14 #18 "IAM — acompanhar roles e permissões" (`existing`) vs agent-15 #5 "IAM — detectar alterações roles e permissões" (`existing`) | Consistency note: both rely on the same core primitives (`iam_change_sequence` at `cloud_audit.py:372`, `rbac_changes` at `cloud_native_audit.py:1954`). Agent-14 checked duplicates only inside its own slice (#19 classificar), not against agent-15's #5. The verbs are distinct (snapshot/policy tracking vs audit-event timeline) so neither is a wrong duplicate mark, but the overlap should be acknowledged rather than left implicit. | both `existing` (unchanged) | agent-14 report row 18; agent-15 report row 5; `docs/CLOUD_AUDIT.md:11,57`, `docs/W3_10A.md:55`. |

Verified-correct points (no finding):

- All cited function/class definitions matched their reported line numbers for every other
  citation checked (≈150 file:line references across the four reports).
- All cited docs and test files exist; `tests/test_w3_13b.py` really contains 41 tests
  (agent-13 row 13 claim), and targeted run is OK.
- Negative-search claims hold: no git object/ref/pack reader (`agent-16` #16–#19), no IaC
  explain function (`agent-16` #9), no commit/branch/tag index (`agent-14` #14), and no firmware
  partition↔string tracking, correlation or explain flow (`agent-13` #1/#4/#6). The only
  "firmware" comparators are version-level (`macos_inventory.py:391`); `compare.py:1-9` is an
  account/persona comparison docstring and was correctly treated as out-of-scope, not as an
  implementation. `cloud_posture.py:4011 _explain_change` is audit-event-only, as reported.
- Actual behaviour inspected for key `existing` rows: `import_eve_json` (`capture_review.py:756`)
  inventories EVE alerts by signature; `import_ids_alerts` (`detection_lifecycle.py:3226`)
  inventories alerts with `by_signature`/`by_sensor`; `correlate_eve` (`:828`) groups by flow_id;
  `compare_sensor_alerts` (`:3307`) produces consistent/divergent/single_sensor verdicts;
  `export_vex`/`export_cdx_vdr` (`vuln_lifecycle.py:3172/:3212`) build and locally validate
  documents. All match the assigned statuses.
- Cross-report consistency: 19 rows in each report; no repeated capability name and no
  overlapping backlog-ID range across the four reports; status counts match each task's recorded
  summary (agent-13 6/10/3, agent-14 4/14/1, agent-15 4/15/0, agent-16 7/7/5 for
  existing/partial/planned).
- Policy: all 76 capability names are benign technical domains (firmware, vulnerabilities, git
  history/integrity, IAM roles/permissions, IDS alerts, IaC); none was marked viable on people
  search, unauthorised access, exploitation, stealth collection or credential theft.

## Commands run

| Command | Outcome |
|---|---|
| `python3 -m compileall -q garbage_intel tests` | exit 0 (no output) |
| `python3 -m unittest discover -s tests -p 'test_w3_13b.py' -q` | exit 0 — `Ran 41 tests ... OK` |
| `grep -rn "def compare_findings" garbage_intel/` and `grep -rn "def detect_moved_duplicates" garbage_intel/` | located both in `code_iac_audit.py:733` / `:660` (source of two findings) |
| `grep -rniE "fsck|git object|\.git/objects|refs/heads|pack.?file|cat-file|verify_pack|loose object" garbage_intel/ tools/ --include=*.py` | no git-internals reader (only a URL in `intel_list_connectors.py:22` and `verify_acquisition_package` aliases) — supports agent-16 #16–#19 |
| `grep -rniE "def .*explain\|explicar\|explain_" garbage_intel/code_iac_audit.py garbage_intel/iac_code_audit.py garbage_intel/k8s_audit.py` | no IaC explain function — supports agent-16 #9 |
| `grep -rniE "def .*firmware\|firmware.*partition\|partition.*string" garbage_intel/ --include=*.py` | only `macos_inventory.py:364/:391` version helpers — supports agent-13 #1/#4/#6 |
| Inline Python (stdin) line-definition checker over ≈150 cited `file:line`+token pairs; doc/test existence loop; cross-report name/ID/status parser | confirmed all but the four citation errors listed above; 0 duplicate names, 0 ID overlaps |

## Summary

Verified all 76 classifications in agents 13–16. No false `existing`, no false `planned`, no
missed or incorrect duplicate marks, no missing evidence that changes a status and no policy
violation was found. Four minor evidence-citation defects (two wrong file attributes in agent-14
rows 8/10 and two wrong line numbers in agent-13 row 16 / agent-16 row 12) plus one cross-report
overlap note (IAM acompanhar vs detectar alterações) are recorded above; none alters a status.
Both local verification commands passed. Stage 01 can proceed, with the citation fixes applied
as bookkeeping.
