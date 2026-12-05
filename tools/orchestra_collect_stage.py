#!/usr/bin/env python3
"""Record a completed implementation task in Orchestra state.

Usage: python3 tools/orchestra_collect_stage.py <task-number> <summary>
"""
from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ORCH = REPO / ".orchestra"


def main() -> None:
    task_no = int(sys.argv[1])
    summary = " ".join(sys.argv[2:]) or "Implementation task completed."
    tid = f"T{task_no:03d}"
    candidates = list((ORCH / "tasks").glob(f"stage*-task-{task_no:02d}.md"))
    candidates += [p for p in (ORCH / "tasks").glob("*.md") if p.name.startswith(f"stage") and f"-p{task_no:02d}" in p.name.lower()]
    if not candidates:
        # Fall back to the Nth task by filename order.
        all_tasks = sorted((ORCH / "tasks").glob("*.md"))
        if task_no > len(all_tasks):
            raise SystemExit(f"No task {tid} found")
        task = all_tasks[task_no - 1]
    else:
        task = candidates[0]

    text = task.read_text(encoding="utf-8")
    text = text.replace("status: running", "status: done", 1).replace("status: ready", "status: done", 1).replace("status: pending", "status: done", 1)
    start = text.index("## Result")
    head, tail = text[:start], text[start:]
    files_changed = ", ".join(re.findall(r'"([^"]+\.(?:py|js|md|html))"', head)) or "see task objective"
    new_tail = "\n".join([
        "## Result",
        f"summary: {summary}",
        f"files_changed: {files_changed}",
        f"full_output: .orchestra/results/{task.stem}.md",
        "",
    ])
    task.write_text(head + new_tail, encoding="utf-8")

    hb = ORCH / "running" / f"{tid}.json"
    if hb.exists():
        hb.unlink()
    out = ORCH / "results" / f"{task.stem}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f"# {tid} result\n\n{summary}\n", encoding="utf-8")

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    hist.write_text(hist.read_text(encoding="utf-8")
                    + f"- [{hh}] {tid} — done. {summary[:180]}\n", encoding="utf-8")
    log = ORCH / "AGENT_LOG.md"
    log.write_text(log.read_text(encoding="utf-8")
                   + f"| 002 | A | {task_no:02d} | {tid} | done — {summary[:100]} |\n", encoding="utf-8")

    tasks = list((ORCH / "tasks").glob("*.md"))
    done = sum("status: done" in p.read_text(encoding="utf-8") for p in tasks)
    failed = sum("status: failed" in p.read_text(encoding="utf-8") for p in tasks)
    dag = ORCH / "dag.md"
    d = dag.read_text(encoding="utf-8")
    d = re.sub(r'^total_tasks: "?\d+"?', f"total_tasks: {len(tasks)}", d, flags=re.M)
    d = re.sub(r"^completed: \d+", f"completed: {done}", d, flags=re.M)
    d = re.sub(r"^failed: \d+", f"failed: {failed}", d, flags=re.M)
    d = re.sub(r"^status: \w+", "done" if done == len(tasks) else "running", d, count=1, flags=re.M)
    d = re.sub(r"^running$", "", d, flags=re.M)
    lines = []
    for line in d.splitlines():
        if line.startswith(f"| {tid} |"):
            parts = line.split("|")
            parts[-2] = " done "
            line = "|".join(parts)
        lines.append(line)
    dag.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{tid}: done ({done}/{len(tasks)}) — {task.name}")


if __name__ == "__main__":
    main()
