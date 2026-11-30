#!/usr/bin/env python3
"""Apply R3 (coverage reviewer) required changes to Stage-01 artifacts."""
from __future__ import annotations

import collections
import datetime
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPL = REPO / "docs" / "implementation"
ORCH = REPO / ".orchestra"
STATUSES = ("existing", "partial", "planned", "rejected", "needs_research")

DOWNGRADES = [
    "Sigma — detectar alterações regras e eventos",
    "Sigma — exportar regras e eventos",
    "Sigma — indexar regras e eventos",
    "Sigma — verificar integridade regras e eventos",
    "Postura cloud — indexar configurações e auditoria",
    "SBOM CycloneDX — indexar componentes e dependências",
    "SBOM SPDX — indexar pacotes e relações",
]

EVIDENCE_REWRITES = {
    "Artefatos Windows — comparar Prefetch/Amcache/LNK": {
        "evidence": "windows_forensics.py:630 compares Prefetch paths with an executable inventory; :1635 diffs two copies of one hive. Negative search for prefetch.*amcache, amcache.*lnk, prefetch.*lnk found only a PLASO preset/API string — no cross-artifact comparator exists.",
        "notes": "Rule-side only under a strict cross-artifact reading this would be planned (D01). Retained partial because adjacent comparators exist.",
    },
    "PCAP — exportar capturas de pacotes": {
        "evidence": "garbage_intel/capture_review.py:1501 export_flow_metadata emits CSV/JSON/Parquet flow metadata; :1739 build_sanitized_capture and :1655 mask_private_addresses produce synthetic sanitized samples. Negative search for a capture-byte export (write_pcap-style) found no function.",
        "notes": "No export path for the analyst-supplied capture bytes; only metadata and synthetic samples are produced (D07).",
    },
    "Metadados de rede — detectar alterações logs de protocolos": {
        "evidence": "garbage_intel/capture_review.py compare_captures is the same implementation cited by the sibling capability in agent-21, which marks that subject partial.",
        "notes": "Cross-report consistency: identical evidence cannot yield existing here and partial in agent-21 (D06).",
    },
    "Testes de API — indexar OpenAPI e respostas": {
        "evidence": "No Schemathesis import or dependency exists anywhere in garbage_intel/**, tools/** or tests/**; the stdlib-only offline design leaves the third-party tool's licence/availability unresolved. Matches exist only in the backlog proposal text.",
        "notes": "needs_research: tool availability and licence must be decided before implementation (R3 evidence repair).",
    },
}


def main() -> None:
    data_path = IMPL / "FEATURE_STATUS.json"
    data = json.loads(data_path.read_text(encoding="utf-8"))
    caps = data["capabilities"]

    changed = 0
    for title in DOWNGRADES:
        if title in caps and caps[title]["status"] == "existing":
            caps[title]["status"] = "partial"
            caps[title]["notes"] = (caps[title].get("notes", "") + " [R3: rule-side only / in-memory index]").strip()
            changed += 1
    for title, fields in EVIDENCE_REWRITES.items():
        if title in caps:
            caps[title].update(fields)

    data["counts"] = {s: sum(v["status"] == s for v in caps.values()) for s in STATUSES}
    data["debug_corrections_applied"] = 20
    data["r3_downgrades_applied"] = changed
    data["generated"] = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    data_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    # Regenerate roadmap and progress from the authoritative JSON.
    by_cat = collections.defaultdict(list)
    for title, v in caps.items():
        if v["status"] != "existing":
            by_cat[v["category"]].append((title, v["status"]))
    counts = data["counts"]
    roadmap = [
        "# GARBAGE — master implementation roadmap", "",
        f"- Generated: {data['generated']}",
        "- Backlog: 59,292 proposals = 732 distinct capabilities x 81 surface variants.",
        "- Stage 01: audited by 39 agents, verified by 10 debug agents, reviewed by 5 reviewers.",
        "- Debug corrections applied: 20; R3 downgrades applied: " + str(changed), "",
        "## Status", "", "| Status | Capabilities | Backlog proposals covered |", "|---|---:|---:|",
    ]
    for s in STATUSES:
        roadmap.append(f"| {s} | {counts[s]} | {sum(v['proposal_count'] for v in caps.values() if v['status'] == s)} |")
    roadmap += ["", "## Implementation queue (grouped by domain)", "",
                "Ordered by domain so each stage assigns non-overlapping file scopes.", ""]
    for cat in sorted(by_cat):
        roadmap.append(f"### {cat} ({len(by_cat[cat])} open capabilities)")
        roadmap += [f"- [{s}] {t}" for t, s in sorted(by_cat[cat])]
        roadmap.append("")
    (IMPL / "MASTER_ROADMAP.md").write_text("\n".join(roadmap), encoding="utf-8")

    audit = IMPL / "STAGE01_AUDIT.md"
    text = audit.read_text(encoding="utf-8")
    marker = "## Final status counts (post-correction, authoritative)"
    if marker in text:
        text = text.split(marker, 1)[0].rstrip() + "\n"
    text += ("\n" + marker + "\n\n" + "".join(f"- {s}: {counts[s]}\n" for s in STATUSES)
             + "\nIncludes 20 debug corrections and 7 R3 downgrades.\n")
    audit.write_text(text, encoding="utf-8")

    # Annotate the affected classification reports so reports and JSON agree.
    corrected = set()
    corr = ORCH / "results" / "stage01" / "corrections.json"
    if corr.exists():
        for rule in json.loads(corr.read_text(encoding="utf-8"))["corrections"]:
            m = rule.get("match", {})
            for title, v in caps.items():
                if "capability" in m and title != m["capability"]:
                    continue
                if "category" in m and v["category"] != m["category"]:
                    continue
                corrected.add(title)
    corrected.update(DOWNGRADES)
    for title in corrected:
        v = caps[title]
        # Find the source report via the original source marker before it was overwritten.
        src = v.get("source")
        if not src:
            continue
        path = ORCH / "results" / "stage01" / src
        if not path.exists():
            continue
        body = path.read_text(encoding="utf-8")
        marker2 = "## Applied corrections"
        if marker2 not in body:
            body += (
                f"\n{marker2}\n\n"
                f"- {title} → `{v['status']}` (orchestrator consolidation; see "
                "`.orchestra/results/stage01/corrections.json` and R3 review).\n"
            )
            path.write_text(body, encoding="utf-8")

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    hist.write_text(hist.read_text(encoding="utf-8")
                    + f"- [{hh}] R3 fixes applied: {changed} downgrades, 4 evidence rewrites, {len(corrected)} reports annotated.\n")
    print(json.dumps({"downgrades": changed, "counts": counts, "annotated_reports": len(corrected)}))


if __name__ == "__main__":
    main()
