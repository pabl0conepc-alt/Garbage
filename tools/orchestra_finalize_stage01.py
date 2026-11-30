#!/usr/bin/env python3
"""Apply verified debug corrections and regenerate Stage-01 derived reports."""
from __future__ import annotations

import collections
import datetime
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPL = REPO / "docs" / "implementation"
ORCH = REPO / ".orchestra"
STATUSES = ("existing", "partial", "planned", "rejected", "needs_research")


def main() -> None:
    data_path = IMPL / "FEATURE_STATUS.json"
    data = json.loads(data_path.read_text(encoding="utf-8"))
    corr_path = ORCH / "results" / "stage01" / "corrections.json"
    corrections = json.loads(corr_path.read_text(encoding="utf-8"))["corrections"] if corr_path.exists() else []

    applied = 0
    for correction in corrections:
        match = correction["match"]
        for title, entry in data["capabilities"].items():
            if "capability" in match and title != match["capability"]:
                continue
            if "category" in match and entry["category"] != match["category"]:
                continue
            if "status" in match and entry["status"] != match["status"]:
                continue
            if "status_in" in match and entry["status"] not in match["status_in"]:
                continue
            if entry["status"] != correction["status"]:
                entry["status"] = correction["status"]
                entry["notes"] = (entry.get("notes", "") + f" [debug correction: {correction['reason']}]").strip()
                applied += 1

    data["generated"] = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    data["debug_corrections_applied"] = applied
    counts = collections.Counter(v["status"] for v in data["capabilities"].values())
    data["counts"] = dict(counts)
    data_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    now = data["generated"]
    by_cat = collections.defaultdict(list)
    for title, v in data["capabilities"].items():
        if v["status"] != "existing":
            by_cat[v["category"]].append((title, v["status"]))
    roadmap = [
        "# GARBAGE — master implementation roadmap",
        "",
        f"- Generated: {now}",
        "- Backlog: 59,292 proposals = 732 distinct capabilities x 81 surface variants.",
        "- Stage 01: audited by 39 agents, verified by 10 debug agents, reviewed by 5 reviewers.",
        f"- Debug corrections applied: {applied}",
        "",
        "## Status",
        "",
        "| Status | Capabilities | Backlog proposals covered |",
        "|---|---:|---:|",
    ]
    for status in STATUSES:
        roadmap.append(
            f"| {status} | {counts.get(status, 0)} | "
            f"{sum(v['proposal_count'] for v in data['capabilities'].values() if v['status'] == status)} |"
        )
    roadmap += ["", "## Implementation queue (grouped by domain)", "",
                "Ordered by domain so each stage assigns non-overlapping file scopes.", ""]
    for cat in sorted(by_cat):
        items = sorted(by_cat[cat])
        roadmap.append(f"### {cat} ({len(items)} open capabilities)")
        roadmap += [f"- [{status}] {title}" for title, status in items]
        roadmap.append("")
    (IMPL / "MASTER_ROADMAP.md").write_text("\n".join(roadmap), encoding="utf-8")

    progress = [
        "# Implementation progress", "",
        f"- Last update: {now}",
        "- Current stage: 001 — backlog audit (Fase A/B complete, Fase C pending)",
        f"- Capabilities classified: {sum(counts.values())}/{len(data['capabilities'])}",
        f"- Debug corrections applied: {applied}",
        "- Resumption: read `.orchestra/config.md`, `.orchestra/dag.md`, "
        "`docs/implementation/FEATURE_STATUS.json` before continuing.", "",
        "## Stage ledger", "",
        "| Stage | Goal | Status |", "|---|---|---|",
        "| 001 | Audit all 732 capabilities | Fase A/B complete, Fase C pending |", "",
    ]
    (IMPL / "PROGRESS.md").write_text("\n".join(progress), encoding="utf-8")

    # Keep STAGE01_AUDIT.md in sync with the authoritative post-correction data.
    audit = IMPL / "STAGE01_AUDIT.md"
    text = audit.read_text(encoding="utf-8")
    marker = "## Final status counts (post-correction, authoritative)"
    if marker in text:
        text = text.split(marker, 1)[0].rstrip() + "\n"
    text += (
        "\n" + marker + "\n\n"
        + "".join(f"- {s}: {counts.get(s, 0)}\n" for s in STATUSES)
        + "\nSource: `FEATURE_STATUS.json` after applying `.orchestra/results/stage01/corrections.json`.\n"
    )
    audit.write_text(text, encoding="utf-8")

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    line = f"- [{hh}] Fase B complete — 10 debug agents verified 760 classifications; {applied} status corrections applied.\n"
    if line not in hist.read_text(encoding="utf-8"):
        hist.write_text(hist.read_text(encoding="utf-8") + line)
    print(json.dumps({"applied": applied, "counts": dict(counts)}))


if __name__ == "__main__":
    main()
