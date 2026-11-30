#!/usr/bin/env python3
"""Record a completed Stage-01 audit agent result in Orchestra state.

Usage: python3 tools/orchestra_collect.py <agent-number> <one-line-summary>
"""
from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ORCH = REPO / ".orchestra"


def main() -> None:
    agent = int(sys.argv[1])
    summary = " ".join(sys.argv[2:]) or "Stage-01 audit completed."
    tid = f"T{agent:03d}"
    slug = f"stage01-audit-{agent:02d}"
    result_file = f".orchestra/results/stage01/agent-{agent:02d}-classification.md"
    task = ORCH / "tasks" / f"{slug}.md"
    text = task.read_text(encoding="utf-8")
    text = text.replace("status: running", "status: done", 1)
    text = re_sub_result(text, summary, result_file)
    task.write_text(text, encoding="utf-8")

    hb = ORCH / "running" / f"{tid}.json"
    if hb.exists():
        hb.unlink()

    out = ORCH / "results" / f"{tid}.md"
    out.write_text(f"# {tid} result\n\n{summary}\n\nArtifact: {result_file}\n", encoding="utf-8")

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    hist.write_text(
        hist.read_text() + f"- [{hh}] {tid} (Stage 01 audit slice {agent:02d}) — done. {summary[:180]}\n",
        encoding="utf-8",
    )

    agent_log = ORCH / "AGENT_LOG.md"
    agent_log.write_text(
        agent_log.read_text() + f"| 001 | A | {agent:02d} | {tid} | done — {summary[:100]} |\n",
        encoding="utf-8",
    )

    tasks = list((ORCH / "tasks").glob("*.md"))
    done = sum("status: done" in p.read_text(encoding="utf-8") for p in tasks)
    failed = sum("status: failed" in p.read_text(encoding="utf-8") for p in tasks)
    dag = ORCH / "dag.md"
    d = dag.read_text(encoding="utf-8")
    import re as _re
    d = _re.sub(r'^total_tasks: "?\d+"?', f"total_tasks: {len(tasks)}", d, flags=_re.M)
    d = _re.sub(r"^completed: \d+", f"completed: {done}", d, flags=_re.M)
    d = _re.sub(r"^failed: \d+", f"failed: {failed}", d, flags=_re.M)
    d = _re.sub(
        r"^status: \w+",
        "done" if done == len(tasks) else "running",
        d, count=1, flags=_re.M,
    )
    lines = []
    for line in d.splitlines():
        if line.startswith(f"| {tid} |"):
            parts = line.split("|")
            parts[-2] = " done "
            line = "|".join(parts)
        lines.append(line)
    dag.write_text("\n".join(lines) + "\n", encoding="utf-8")

    usage = ORCH / "token-usage.json"
    data = json.loads(usage.read_text(encoding="utf-8"))
    data["tasks"][tid] = {
        "input_tokens": None,
        "output_tokens": None,
        "total_tokens": None,
        "note": "OpenCode subagents do not report token usage; approximate only.",
    }
    usage.write_text(json.dumps(data, indent=2), encoding="utf-8")

    print(f"{tid}: done ({done}/{len(tasks)})")


def re_sub_result(text: str, summary: str, result_file: str) -> str:
    start = text.index("## Result")
    head = text[:start]
    tail = text[start:]
    tail_lines = tail.splitlines()
    new_tail = [
        "## Result",
        f"summary: {summary}",
        "files_changed: " + result_file,
        "full_output: " + result_file,
    ]
    return head + "\n".join(new_tail) + "\n"


if __name__ == "__main__":
    main()
