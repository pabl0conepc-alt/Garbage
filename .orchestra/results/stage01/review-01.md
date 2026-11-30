# Stage 01 (Fase C) — reviewer R1 architecture & consistency review

Scope: read-only review of `docs/implementation/BACKLOG_ANALYSIS.md`, `BACKLOG_CLUSTERS.json`,
`STAGE01_AUDIT.md`, `FEATURE_STATUS.json`, `MASTER_ROADMAP.md`, `PROGRESS.md`,
`.orchestra/dag.md`, `.orchestra/history.md`, plus the Stage-01 agent/debug outputs and the four
orchestration tools. Only this file was written; no source, docs, tests or git index were modified.

## Verdict

**CHANGES REQUIRED** — Stage 01 should not be closed yet. The core data model is sound: the
59,292 = 732 × 81 equivalence rule is exact, every ID is contiguous and uniquely covered, every
capability has a complete 9-context × 9-format cross-product, and the 20 debug corrections are
reproducible from `corrections.json` and match the final `FEATURE_STATUS.json` counts. However, the
published audit summary is stale, the DAG state counter is corrupt, 34 evidence paths are broken,
and the regeneration tooling is not safe/idempotent to rerun. These are consistency/traceability
defects, not classification defects; they are fixable without re-auditing the 732 capabilities.

## Findings

| Severity | Area | Problem | Fix |
|---|---|---|---|
| High | `docs/implementation/STAGE01_AUDIT.md` vs `FEATURE_STATUS.json` / `MASTER_ROADMAP.md` | Status counts disagree. Audit (generated `04:25:41Z`, raw agent verdicts) reports `existing 192, partial 352, planned 151, rejected 0, needs_research 37`; final `FEATURE_STATUS.json` and roadmap (`04:33:57Z`) report `181, 360, 148, 0, 43` after 20 debug corrections. The audit contains no note that it is a pre-correction snapshot, so it reads as the authoritative final audit. `orchestra_finalize_stage01.py` regenerates FEATURE_STATUS/ROADMAP/PROGRESS but **not** the audit. | Regenerate the audit summary from final `FEATURE_STATUS.json` (add a "post-correction status counts" section; explicitly label the preserved raw agent verdicts as a Fase A snapshot), and add that step to `orchestra_finalize_stage01.py`. |
| Medium | `.orchestra/dag.md`, `tools/orchestra_collect.py` | Frontmatter says `completed: 1` (and `total_tasks: "39"` as a string) while all 39 task files and all 39 DAG rows are `done`. Root cause: `collect.py` calls `.replace('completed: 0', …)` once, so only the first collection ever updates the counter; it also contains a no-op `d.replace(f"| {tid} |", f"| {tid} |")` and a dead `for line in d.splitlines(): pass`. | Recompute `completed`/`failed`/`status`/`total_tasks` from the task files on every `collect` run; emit ints, not strings. |
| Medium | `FEATURE_STATUS.json` evidence/notes; agent citations | 34 explicit repo-relative citations do not resolve: `modules/correlation.py`, `modules/cisa_kev.py`, `modules/sigma.py`, `modules/x509.py` (actual paths are `garbage_intel/modules/…`), `docs/DEVELOPMENT_STATUS.md` (file is at repo root), and 18 abbreviated `.../GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md` refs. Additionally all 103 `FUNCIONALIDADES.md:<n>` refs are proposal **IDs**, not file lines — every cited line is off by a constant +39 (e.g. `59170` is actually on line 59209). Debug agents flagged "citation defects" but they persist in the final artifact. | Normalize paths to real repo-relative paths; rewrite citations as `proposal #N` (or as true `file:line`, ID+39). Add a cheap CI check that every explicit `path:line` resolves. |
| Medium | `tools/orchestra_backlog_setup.py`, `orchestra_consolidate.py`, `orchestra_finalize_stage01.py` | Reruns are unsafe/non-reproducible. `setup.py` hardcodes the source at `/home/pablo/Downloads/…` and templates at `REPO.parent/.opencode/...` (outside the repo), and its `main()` overwrites `config.md`, `history.md`, `dag.md`, `token-usage.json`, `AGENT_LOG.md` and all task files (resetting `conventions_collected: false`) — rerunning destroys run state. `consolidate.py` rerun regenerates pre-correction artifacts and silently defaults any missing agent row to `needs_research`, overwriting the 20 applied corrections. `finalize.py` is status-idempotent (re-applying 0 corrections) but appends a second "Fase B complete" history line, rewrites the roadmap/progress provenance to "Debug corrections applied: 0", and still leaves the audit stale. | Parameterize source/template paths (prefer the `.orchestra/input/` copy), add existence guards / `--force`, make all derived artifacts regenerate from `FEATURE_STATUS.json` + `corrections.json` in one idempotent entrypoint, and make history appends idempotent. |
| Low | `FEATURE_STATUS.json` schema | `counts` omits `rejected: 0` (4 keys) while the audit and roadmap emit all 5 statuses; `rejected` never occurs in any capability. Minor schema drift that complicates naive comparisons. | Always emit all five status keys with zero defaults. |
| Low | `.orchestra/history.md` | Non-monotonic / mixed-clock timestamps: `[01:18]` init, then `[04:20]` decomposer/DAG, then `[01:20]`–`[01:34]` agent/debug entries; `config.md` created `04:18:32+00:00` and `PROGRESS.md` last update `04:33:57+00:00`. `collect.py`/`finalize.py` use naive local `datetime.now()` while setup uses UTC ISO. | Use one timezone-aware UTC clock everywhere and annotate/sort history entries. |
| Low | `STAGE01_AUDIT.md` gap notes | 17 of 39 `## Gap notes` sections are hard-truncated at exactly 3000 chars by `gaps[:3000]` in `consolidate.py`, cutting mid-word (e.g. agent-38 ends at "...labels into reason-"). Evidence of real gaps is lost. | Remove truncation or append an explicit `(truncated)` marker and link to the full agent file. |
| Low | `tools/orchestra_backlog_setup.py` | `N_AGENTS = 40` but chunking (`ceil(732/40)=19`) produces only 39 non-empty slices/tasks; the docstring and templates imply 40 agents. | Set `N_AGENTS = 39` or document the empty final slice. |

Verified sound (no finding): source parse yields 59,292 unique contiguous IDs 1..59,292; 732
unique titles in 61 categories; every capability has exactly 81 contiguous IDs and a complete
9×9 context/format cross-product; `BACKLOG_CLUSTERS.json` matches the source field-for-field (0
mismatches); `FEATURE_STATUS.json` titles/backlog_ids/proposal_count match the clusters exactly;
all 732 capabilities appear exactly once across the 39 agent files with matching ID ranges;
roadmap status table (181/360/148/0/43) and all 551 queue entries match `FEATURE_STATUS.json`;
simulating `corrections.json` on the raw agent verdicts yields exactly 20 changes and the final
counts, and re-applying the rules yields 0 further changes (idempotent status data).

## Verification commands

Run from `/home/pablo/Documentos/Projeto Padrão/Garbage` (read-only):

```bash
python3 - <<'PY'
import json,re,pathlib
ok=lambda b: 'PASS' if b else 'FAIL'
cl=json.load(open('docs/implementation/BACKLOG_CLUSTERS.json'))
fs=json.load(open('docs/implementation/FEATURE_STATUS.json'))
src=pathlib.Path('.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md')
nums=[]
for l in src.open(encoding='utf-8'):
    m=re.match(r'^(\d+)\. - \[ \] ',l)
    if m: nums.append(int(m.group(1)))
caps=cl['capabilities']
print(ok(len(nums)==59292 and sorted(nums)==list(range(1,59293))),'source IDs contiguous 1..59292')
print(ok(len(caps)==732 and len({c['title'] for c in caps})==732),'732 unique capabilities')
print(ok(all(len(c['ids'])==81 and len(c['contexts'])==9 and len(c['formats'])==9 for c in caps)),'81 variants = 9 contexts x 9 formats per capability')
print(ok(sorted(i for c in caps for i in c['ids'])==list(range(1,59293))),'no capability missing/double-counted')
print(ok(set(fs['capabilities'])=={c['title'] for c in caps} and all(fs['capabilities'][c['title']]['backlog_ids']==c['ids'] for c in caps)),'FEATURE_STATUS IDs match clusters')
road=pathlib.Path('docs/implementation/MASTER_ROADMAP.md').read_text()
rt={m.group(1):int(m.group(2)) for m in re.finditer(r'^\| (existing|partial|planned|rejected|needs_research) \| (\d+) \|',road,re.M)}
print(ok(all(rt.get(k,0)==v for k,v in fs['counts'].items())),'FEATURE_STATUS counts match roadmap',fs['counts'],rt)
aud=pathlib.Path('docs/implementation/STAGE01_AUDIT.md').read_text()
at={m.group(1):int(m.group(2)) for m in re.finditer(r'^- (existing|partial|planned|rejected|needs_research): (\d+)$',aud,re.M)}
print(ok(all(at.get(k,0)==v for k,v in fs['counts'].items())),'FEATURE_STATUS counts match STAGE01_AUDIT',at)
dag=pathlib.Path('.orchestra/dag.md').read_text()
print(ok(int(re.search(r'^completed: (\d+)',dag,re.M).group(1))==39),'DAG completed field == 39 done tasks')
PY
```

Observed output:

```text
PASS source IDs contiguous 1..59292
PASS 732 unique capabilities
PASS 81 variants = 9 contexts x 9 formats per capability
PASS no capability missing/double-counted
PASS FEATURE_STATUS IDs match clusters
PASS FEATURE_STATUS counts match roadmap {'partial': 360, 'planned': 148, 'existing': 181, 'needs_research': 43} {'existing': 181, 'partial': 360, 'planned': 148, 'rejected': 0, 'needs_research': 43}
FAIL FEATURE_STATUS counts match STAGE01_AUDIT {'existing': 192, 'partial': 352, 'planned': 151, 'rejected': 0, 'needs_research': 37}
FAIL DAG completed field == 39 done tasks
```

Additional read-only checks run (same working directory):
- source/cluster field comparison and per-capability context×format cross-product check (0 mismatches);
- agent-file row coverage, ID-range comparison and raw status recount (732 rows, 0 duplicate/missing titles);
- simulation of `corrections.json` applied to raw agent verdicts (20 changes → final counts; 0 on re-application);
- resolution audit of all explicit `path:line` references in `FEATURE_STATUS.json` (2,185 refs: 34 missing files, 0 out-of-range lines) and of the 103 proposal-ID citations (all +39 offset from true line).

## Recommendation

Do **not** close Stage 01 yet. The three blocking fixes are: (1) regenerate/annotate
`STAGE01_AUDIT.md` so its status counts match the final 181/360/148/0/43 status and teach
`orchestra_finalize_stage01.py` to do it; (2) repair `.orchestra/dag.md` (`completed: 39`, int
`total_tasks`) and fix `orchestra_collect.py` to recompute counts from task files on every run;
(3) fix the 34 broken evidence paths and clarify the 103 `FUNCIONALIDADES.md:<n>` citations as
proposal IDs (not file lines), adding a lightweight reference check. After those, make the four
tooling scripts idempotent/non-destructive (parameterized source/templates, guarded reruns, one
regeneration entrypoint) and clean up the low-severity schema/timestamp/truncation issues. No
re-audit or reclassification of the 732 capabilities is needed — the classification data and the
equivalence mapping are internally consistent and correct.
