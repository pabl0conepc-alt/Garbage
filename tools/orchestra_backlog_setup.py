#!/usr/bin/env python3
"""Deterministic preprocessing for the GARBAGE backlog orchestration run.

Parses the 59,292-proposal backlog, reduces it to 732 distinct capabilities
(capability x 9 contexts x 9 output formats), writes a machine-readable index,
and initializes the Orchestra state for STAGE 001.
"""
from __future__ import annotations

import collections
import datetime
import json
import os
import re
import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKLOG = Path("/home/pablo/Downloads/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md")
ORCH = REPO / ".orchestra"
IMPL = REPO / "docs" / "implementation"
TEMPLATES = REPO.parent / ".opencode" / "skills" / "orchestra" / "templates"
N_AGENTS = 40
STAGE = "01"

RE = re.compile(r"^(\d+)\. - \[ \] \*\*(.+?):\*\* (.*)$")
CTX_RE = re.compile(r"fluxo para ([^;]+)")
TOOL_RE = re.compile(r"inspirado nas capacidades documentadas de ([^;]+)")
MOD_RE = re.compile(r"com ([^;]+)")
FMT_RE = re.compile(r"saída: ([^.]+)")


def parse() -> tuple[list[dict], dict]:
    capabilities: dict[str, dict] = {}
    categories = collections.Counter()
    total = 0
    with BACKLOG.open(encoding="utf-8") as fh:
        for line in fh:
            m = RE.match(line.rstrip("\n"))
            if not m:
                continue
            total += 1
            num, title, body = int(m.group(1)), m.group(2), m.group(3)
            ctx = CTX_RE.search(body)
            tool = TOOL_RE.search(body)
            fmt = FMT_RE.search(body)
            mods = MOD_RE.findall(body)
            category = title.split(" — ", 1)[0]
            categories[category] += 1
            entry = capabilities.setdefault(
                title,
                {
                    "title": title,
                    "category": category,
                    "ids": [],
                    "tools": set(),
                    "contexts": set(),
                    "formats": set(),
                    "modifiers": set(),
                },
            )
            entry["ids"].append(num)
            if ctx:
                entry["contexts"].add(ctx.group(1))
            if tool:
                entry["tools"].add(tool.group(1))
            if fmt:
                entry["formats"].add(fmt.group(1).strip())
            entry["modifiers"].update(mod.strip() for mod in mods)
    for entry in capabilities.values():
        for key in ("tools", "contexts", "formats", "modifiers"):
            entry[key] = sorted(entry[key])
    meta = {
        "total_proposals": total,
        "distinct_capabilities": len(capabilities),
        "distinct_categories": len(categories),
        "contexts": 9,
        "formats": 9,
        "variants_per_capability": total // len(capabilities),
        "top_categories": dict(categories.most_common(20)),
    }
    ordered = sorted(capabilities.values(), key=lambda e: (e["category"], e["title"]))
    return ordered, meta


def write_backlog_artifacts(ordered: list[dict], meta: dict) -> None:
    IMPL.mkdir(parents=True, exist_ok=True)
    (ORCH / "input" / "clusters").mkdir(parents=True, exist_ok=True)

    index = {
        "source": str(BACKLOG),
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "equivalence_rule": (
            "Two proposals are technically equivalent when the capability title is "
            "identical and only the operation context (9 values) or output format "
            "(9 values) changes. Modifiers are derived from the same cycle."
        ),
        "meta": meta,
        "capabilities": ordered,
    }
    (IMPL / "BACKLOG_CLUSTERS.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines = [
        "# Backlog equivalence analysis",
        "",
        f"- Source: `{BACKLOG.name}`",
        f"- Total proposals: **{meta['total_proposals']}**",
        f"- Distinct capabilities: **{meta['distinct_capabilities']}**",
        f"- Variants per capability: **{meta['variants_per_capability']}** "
        "(9 contexts x 9 output formats)",
        "",
        "## Rule",
        "",
        index["equivalence_rule"],
        "",
        "## Largest categories",
        "",
    ]
    for cat, count in meta["top_categories"].items():
        lines.append(f"- {cat}: {count} proposals")
    lines += [
        "",
        "## Deliverable",
        "",
        "Each capability is evaluated once by an audit agent; its verdict applies to "
        "all 81 surface variants. The full ID-to-capability mapping is in "
        "`BACKLOG_CLUSTERS.json`.",
        "",
    ]
    (IMPL / "BACKLOG_ANALYSIS.md").write_text("\n".join(lines), encoding="utf-8")

    chunk_size = (len(ordered) + N_AGENTS - 1) // N_AGENTS
    for i in range(N_AGENTS):
        group = ordered[i * chunk_size : (i + 1) * chunk_size]
        if not group:
            continue
        out = [
            f"# Stage {STAGE} — audit slice {i + 1:02d}/{N_AGENTS}",
            f"# {len(group)} distinct capabilities "
            f"({len(group) * meta['variants_per_capability']} backlog proposals)",
            "",
        ]
        for entry in group:
            ids = entry["ids"]
            out.append(
                f"- {entry['title']} | ids {ids[0]:04d}-{ids[-1]:04d} "
                f"| tool: {', '.join(entry['tools'])}"
            )
        path = ORCH / "input" / "clusters" / f"stage{STAGE}-slice-{i + 1:02d}.md"
        path.write_text("\n".join(out) + "\n", encoding="utf-8")


def render(template_name: str, values: dict[str, str]) -> str:
    text = (TEMPLATES / template_name).read_text(encoding="utf-8")
    for key, value in values.items():
        # Handle both {{KEY}} and {{KEY|default}} placeholder forms.
        text = re.sub(r"\{\{" + re.escape(key) + r"(?:\|[^}]*)?\}\}", lambda _: str(value), text)
    text = re.sub(r"\{\{[^}|]+\|([^}]*)\}\}", r"\1", text)
    return text


def init_state() -> None:
    for sub in ("input", "tasks", "results", "running", "evidence"):
        (ORCH / sub).mkdir(parents=True, exist_ok=True)
    (ORCH / "results" / f"stage{STAGE}").mkdir(parents=True, exist_ok=True)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    config = render(
        "config-template.md",
        {
            "PROJECT_NAME": "Garbage",
            "TIMESTAMP": now,
            "TOKEN_BUDGET": "80000",
            "AUTONOMY": "full_auto",
            "MAX_RETRIES": "2",
            "MAX_PARALLEL": "10",
            "FALLBACK_MODE": "auto",
            "AGENT_MODEL": "sonnet (ignored: OpenCode forbids model override)",
            "AGENT_TYPE": "general-purpose -> OpenCode agent 'general'",
            "USE_WORKTREES": "false (worktree isolation unavailable for this run)",
            "BRANCH_NAME": "feat/backlog-orchestration",
            "BRANCH_BASE": "orchestration/tudo",
            "PRIMARY_REPO": "Garbage",
            "REGISTERED_REPOS": "",
            "CONVENTIONS_COLLECTED": "false",
        },
    )
    (ORCH / "config.md").write_text(config, encoding="utf-8")

    (ORCH / "history.md").write_text(
        "# Orchestra history — Garbage backlog\n\n"
        f"- [{datetime.datetime.now():%H:%M}] Run initialized (fresh): 59,292 proposals "
        "reduced to 732 capabilities. Previous empty .orchestra/ left untouched.\n",
        encoding="utf-8",
    )
    (ORCH / "token-usage.json").write_text(
        json.dumps(
            {
                "run_total": {
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": 0,
                    "total_budget": 0,
                },
                "tasks": {},
                "calibration": {"ratio": 1.0, "sample_size": 0, "recent_tasks": []},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (ORCH / "dag.md").write_text(
        render("dag-template.md", {"TOTAL_TASKS": "0", "TASK_ROWS": "", "WAVE_LIST": ""}),
        encoding="utf-8",
    )
    shutil.copyfile(BACKLOG, ORCH / "input" / BACKLOG.name)
    (ORCH / "input" / "prompt.md").write_text(
        "Mission: autonomously evaluate the GARBAGE backlog of 59,292 proposals and "
        "implement every viable feature, with persistent state and staged "
        "implementation/debug/review cycles. See docs/implementation/MASTER_ROADMAP.md.\n",
        encoding="utf-8",
    )
    (ORCH / "AGENT_LOG.md").write_text(
        "# Agent log\n\n| Stage | Phase | Agent | Task | Outcome |\n|---|---|---|---|---|\n",
        encoding="utf-8",
    )


def write_tasks(ordered: list[dict]) -> None:
    chunk_size = (len(ordered) + N_AGENTS - 1) // N_AGENTS
    rows = []
    for i in range(N_AGENTS):
        group = ordered[i * chunk_size : (i + 1) * chunk_size]
        if not group:
            continue
        slug = f"stage{STAGE}-audit-{i + 1:02d}"
        tid = f"T{i + 1:03d}"
        slice_path = f".orchestra/input/clusters/stage{STAGE}-slice-{i + 1:02d}.md"
        result_path = f".orchestra/results/stage{STAGE}/agent-{i + 1:02d}-classification.md"
        body = render(
            "task-template.md",
            {
                "ID": tid,
                "TITLE": f"Stage {STAGE} audit slice {i + 1:02d} ({len(group)} capabilities)",
                "DEPENDS_ON": "[]",
                "BLOCKS": "[]",
                "TOKEN_BUDGET": "80000",
                "PRIORITY": "high",
                "AUTONOMY": "full_auto",
                "TARGET_REPO": "",
                "RETRY_COUNT": "0",
                "EVIDENCE": "false",
                "OBJECTIVE": (
                    f"Classify the {len(group)} distinct capabilities in {slice_path} "
                    "against the current GARBAGE repository, producing an evidence-backed "
                    "status and gap list."
                ),
                "SPEC_SECTIONS": "[]",
                "RELEVANT_FILES": f'["{slice_path}"]',
                "UPSTREAM_TASKS": "[]",
                "CONTEXT_REPOS": "[]",
                "CONTEXT_FILES": '["docs/implementation/BACKLOG_ANALYSIS.md", "README.md"]',
                "ACCEPTANCE_CRITERIA": "\n".join(
                    [
                        f"- [ ] All {len(group)} assigned capabilities receive exactly one status "
                        "from: existing, partial, planned, rejected, needs_research.",
                        "- [ ] Each classification cites concrete evidence: repo file path with "
                        "line/section, or a documented search that found no implementation.",
                        "- [ ] Equivalent capabilities within the slice are marked as duplicates "
                        "with a representative capability named.",
                        f"- [ ] The full result table is written to {result_path}.",
                        "- [ ] No capability is marked implemented solely because a module name "
                        "looks similar; actual behavior was inspected.",
                    ]
                ),
            },
        )
        (ORCH / "tasks" / f"{slug}.md").write_text(body, encoding="utf-8")
        rows.append(f"| {tid} | Stage {STAGE} audit slice {i + 1:02d} | Garbage | — | pending |")

    dag = render(
        "dag-template.md",
        {
            "TOTAL_TASKS": str(len(rows)),
            "TASK_ROWS": "\n".join(rows),
            "WAVE_LIST": "- Wave 1: " + ", ".join(f"T{i:03d}" for i in range(1, len(rows) + 1)),
        },
    )
    (ORCH / "dag.md").write_text(dag, encoding="utf-8")


def main() -> None:
    ordered, meta = parse()
    write_backlog_artifacts(ordered, meta)
    init_state()
    write_tasks(ordered)
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    print(f"tasks: {len(list((ORCH / 'tasks').glob('*.md')))}")


if __name__ == "__main__":
    main()
