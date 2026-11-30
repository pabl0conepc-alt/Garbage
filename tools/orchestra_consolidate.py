#!/usr/bin/env python3
"""Consolidate Stage-01 audit agent outputs into persistent progress artifacts.

Reads .orchestra/results/stage01/agent-NN-classification.md files, validates
coverage against the deterministic capability index, and writes:
  docs/implementation/FEATURE_STATUS.json
  docs/implementation/STAGE01_AUDIT.md
  docs/implementation/MASTER_ROADMAP.md
  docs/implementation/PROGRESS.md
"""
from __future__ import annotations

import collections
import datetime
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPL = REPO / "docs" / "implementation"
RESULTS = REPO / ".orchestra" / "results" / "stage01"
INDEX = IMPL / "BACKLOG_CLUSTERS.json"
STATUSES = ("existing", "partial", "planned", "rejected", "needs_research")
STATUS_RE = re.compile(r"\b(" + "|".join(STATUSES) + r")\b", re.IGNORECASE)


def cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_result(path: Path) -> tuple[list[dict], str]:
    rows: list[dict] = []
    gaps = ""
    text = path.read_text(encoding="utf-8")
    if "## Gaps" in text:
        gaps = text.split("## Gaps", 1)[1].strip()
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            continue
        c = cells(line)
        if len(c) < 4:
            continue
        if c[0].lower() in {"#", "n", "capability", "---"} or set(c[0]) <= set("-: "):
            continue
        status_idx = next(
            (i for i, cell in enumerate(c) if cell.strip().lower() in STATUSES), None
        )
        if status_idx is None:
            m = STATUS_RE.search(" ".join(c))
            if not m:
                continue
            status = m.group(1).lower()
            status_idx = 3
        else:
            status = c[status_idx].strip().lower()
        rows.append(
            {
                "capability": c[1] if len(c) > 1 else "",
                "ids": c[2] if len(c) > 2 else "",
                "status": status,
                "evidence": c[status_idx + 1] if len(c) > status_idx + 1 else "",
                "notes": c[status_idx + 2] if len(c) > status_idx + 2 else "",
                "source": path.name,
            }
        )
    return rows, gaps


def main() -> None:
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    capabilities = index["capabilities"]
    expected = {c["title"] for c in capabilities}

    collected: dict[str, dict] = {}
    gaps_by_file: dict[str, str] = {}
    files = sorted(RESULTS.glob("agent-*-classification.md"))
    for path in files:
        rows, gaps = parse_result(path)
        gaps_by_file[path.name] = gaps
        for row in rows:
            title = row["capability"]
            if title in expected:
                collected[title] = row

    missing = sorted(expected - set(collected))
    feature_status: dict[str, dict] = {}
    for cap in capabilities:
        title = cap["title"]
        verdict = collected.get(title)
        feature_status[title] = {
            "category": cap["category"],
            "backlog_ids": cap["ids"],
            "status": verdict["status"] if verdict else "needs_research",
            "evidence": verdict["evidence"] if verdict else "no audit result produced",
            "notes": verdict["notes"] if verdict else "unclassified — must be re-audited",
            "source": verdict["source"] if verdict else None,
            "proposal_count": len(cap["ids"]),
        }

    counts = collections.Counter(v["status"] for v in feature_status.values())
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    (IMPL / "FEATURE_STATUS.json").write_text(
        json.dumps(
            {
                "generated": now,
                "source": "59,292 proposals collapsed to 732 capabilities",
                "audit_files": [p.name for p in files],
                "counts": dict(counts),
                "unclassified": missing,
                "capabilities": feature_status,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    md = [
        "# Stage 01 — backlog audit",
        "",
        f"- Generated: {now}",
        f"- Audit files processed: {len(files)}",
        f"- Capabilities classified: {len(collected)}/{len(expected)}",
        "",
        "## Status counts",
        "",
    ]
    for status in STATUSES:
        md.append(f"- {status}: {counts.get(status, 0)}")
    if missing:
        md += ["", "## Unclassified capabilities", ""]
        md += [f"- {title}" for title in missing]
    md += ["", "## Gap notes from audit agents", ""]
    for name, gaps in sorted(gaps_by_file.items()):
        md += [f"### {name}", "", gaps[:3000] or "(none)", ""]
    (IMPL / "STAGE01_AUDIT.md").write_text("\n".join(md), encoding="utf-8")

    by_cat: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    for title, v in feature_status.items():
        if v["status"] in {"partial", "planned", "needs_research"}:
            by_cat[v["category"]].append((title, v["status"]))
    roadmap = [
        "# GARBAGE — master implementation roadmap",
        "",
        f"- Generated: {now}",
        "- Backlog: 59,292 proposals = 732 distinct capabilities x 81 surface variants.",
        f"- Stage 01 audit: {len(collected)}/{len(expected)} capabilities classified.",
        "",
        "## Status",
        "",
        "| Status | Capabilities | Backlog proposals covered |",
        "|---|---:|---:|",
    ]
    for status in STATUSES:
        roadmap.append(
            f"| {status} | {counts.get(status, 0)} | "
            f"{sum(v['proposal_count'] for v in feature_status.values() if v['status'] == status)} |"
        )
    roadmap += [
        "",
        "## Implementation queue (grouped by domain)",
        "",
        "Ordered by domain so each stage can dispatch agents on non-overlapping file scopes.",
        "",
    ]
    for cat in sorted(by_cat):
        items = by_cat[cat]
        roadmap.append(f"### {cat} ({len(items)} open capabilities)")
        for title, status in sorted(items):
            roadmap.append(f"- [{status}] {title}")
        roadmap.append("")
    (IMPL / "MASTER_ROADMAP.md").write_text("\n".join(roadmap), encoding="utf-8")

    progress = [
        "# Implementation progress",
        "",
        f"- Last update: {now}",
        "- Current stage: 001 — backlog audit (Fase A dispatched, Fase B/C pending)",
        f"- Capabilities classified: {len(collected)}/{len(expected)}",
        "- Resumption: read `.orchestra/config.md`, `.orchestra/dag.md`, "
        "`docs/implementation/FEATURE_STATUS.json` before continuing.",
        "",
        "## Stage ledger",
        "",
        "| Stage | Goal | Status |",
        "|---|---|---|",
        "| 001 | Audit all 732 capabilities | in progress |",
        "",
    ]
    (IMPL / "PROGRESS.md").write_text("\n".join(progress), encoding="utf-8")

    print(json.dumps({"files": len(files), "classified": len(collected), "missing": len(missing), "counts": dict(counts)}))


if __name__ == "__main__":
    main()
