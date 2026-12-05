#!/usr/bin/env python3
"""Generate Orchestra task files for an implementation stage from a work-package spec.

Usage: python3 tools/orchestra_stage_tasks.py <stage-number>

Input spec: .orchestra/input/stageNN-packages.json
  {
    "stage": "02",
    "packages": [
      {
        "id": "P01",
        "title": "Implement git object reader",
        "objective": "Read loose objects and pack index v2 from an analyst-supplied .git directory.",
        "files": ["garbage_intel/git_objects.py", "tests/test_git_objects.py"],
        "criteria": ["...", "..."],
        "depends_on": [],
        "priority": "high",
        "verification": "python3 -m unittest tests.test_git_objects -q"
      }
    ]
  }
"""
from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ORCH = REPO / ".orchestra"
TEMPLATES = REPO.parent / ".opencode" / "skills" / "orchestra" / "templates"


def render(name: str, values: dict[str, str]) -> str:
    text = (TEMPLATES / name).read_text(encoding="utf-8")
    for key, value in values.items():
        text = re.sub(r"\{\{" + re.escape(key) + r"(?:\|[^}]*)?\}\}", lambda _: str(value), text)
    return re.sub(r"\{\{[^}|]+\|([^}]*)\}\}", r"\1", text)


def main() -> None:
    stage = sys.argv[1].zfill(2)
    spec_path = ORCH / "input" / f"stage{stage}-packages.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    tasks_dir = ORCH / "tasks"
    # Archive previous stage task files so the DAG reflects only the current stage.
    archive = ORCH / "results" / f"stage{int(stage)-1:02d}" / "tasks"
    archive.mkdir(parents=True, exist_ok=True)
    for old in tasks_dir.glob("*.md"):
        old.rename(archive / old.name)

    rows: list[str] = []
    for i, pkg in enumerate(spec["packages"], 1):
        tid = f"T{i:03d}"
        slug = f"stage{stage}-{pkg['id'].lower()}"
        files = pkg.get("files", [])
        criteria = "\n".join(f"- [ ] {c}" for c in pkg["criteria"])
        body = render(
            "task-template.md",
            {
                "ID": tid,
                "TITLE": pkg["title"][:60],
                "DEPENDS_ON": json.dumps(pkg.get("depends_on", [])),
                "BLOCKS": "[]",
                "TOKEN_BUDGET": "80000",
                "PRIORITY": pkg.get("priority", "high"),
                "AUTONOMY": "full_auto",
                "TARGET_REPO": "",
                "RETRY_COUNT": "0",
                "EVIDENCE": "true",
                "OBJECTIVE": pkg["objective"],
                "SPEC_SECTIONS": "[]",
                "RELEVANT_FILES": json.dumps(files),
                "UPSTREAM_TASKS": json.dumps(pkg.get("depends_on", [])),
                "CONTEXT_REPOS": "[]",
                "CONTEXT_FILES": json.dumps(["docs/implementation/FEATURE_STATUS.json", "docs/implementation/MASTER_ROADMAP.md"]),
                "ACCEPTANCE_CRITERIA": criteria,
            },
        )
        (tasks_dir / f"{slug}.md").write_text(body, encoding="utf-8")
        rows.append(
            f"| {tid} | {pkg['title'][:50]} | Garbage | "
            f"{', '.join(pkg.get('depends_on', [])) or '—'} | pending |"
        )

    waves: list[str] = []
    assigned: set[str] = set()
    wave_no = 1
    remaining = {f"T{i:03d}": set(p["depends_on"]) for i, p in enumerate(spec["packages"], 1)}
    while remaining:
        ready = [t for t, deps in remaining.items() if deps <= assigned]
        if not ready:
            ready = list(remaining)
        waves.append(f"- Wave {wave_no}: " + ", ".join(sorted(ready)))
        assigned.update(ready)
        for t in ready:
            remaining.pop(t)
        wave_no += 1

    dag = render(
        "dag-template.md",
        {"TOTAL_TASKS": str(len(rows)), "TASK_ROWS": "\n".join(rows), "WAVE_LIST": "\n".join(waves)},
    )
    (ORCH / "dag.md").write_text(dag, encoding="utf-8")

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    hist.write_text(hist.read_text() + f"- [{hh}] Stage {stage} decomposed — {len(rows)} tasks across {wave_no-1} waves.\n")
    print(f"stage {stage}: {len(rows)} tasks, {wave_no-1} waves")


if __name__ == "__main__":
    main()
