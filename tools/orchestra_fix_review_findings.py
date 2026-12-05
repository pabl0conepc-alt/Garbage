#!/usr/bin/env python3
"""Apply the three blocking fixes from reviewer R1 (Stage 01 closure)."""
from __future__ import annotations

import collections
import datetime
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IMPL = REPO / "docs" / "implementation"
ORCH = REPO / ".orchestra"
STATUSES = ("existing", "partial", "planned", "rejected", "needs_research")

PATH_FIXES = {
    "modules/correlation.py": "garbage_intel/modules/correlation.py",
    "modules/cisa_kev.py": "garbage_intel/modules/cisa_kev.py",
    "modules/sigma.py": "garbage_intel/modules/sigma.py",
    "modules/x509.py": "garbage_intel/modules/x509.py",
    "docs/DEVELOPMENT_STATUS.md": "DEVELOPMENT_STATUS.md",
    ".../GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md": "GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md",
}
PROPOSAL_RE = re.compile(r"GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES\.md:(\d+)")


def normalise(text: str) -> str:
    for old, new in PATH_FIXES.items():
        text = text.replace(old, new)
    return PROPOSAL_RE.sub(lambda m: f"proposal #{m.group(1)}", text)


def main() -> None:
    data_path = IMPL / "FEATURE_STATUS.json"
    data = json.loads(data_path.read_text(encoding="utf-8"))
    changed = 0
    for entry in data["capabilities"].values():
        for field in ("evidence", "notes"):
            before = entry.get(field, "")
            after = normalise(before)
            if after != before:
                entry[field] = after
                changed += 1
    data["counts"] = {s: sum(v["status"] == s for v in data["capabilities"].values()) for s in STATUSES}
    data["citation_normalisation"] = "applied (R1 finding 3)"
    data_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    # Fix 1: regenerate the audit summary header/counts from final status data.
    audit = IMPL / "STAGE01_AUDIT.md"
    text = audit.read_text(encoding="utf-8")
    text = re.sub(
        r"## Status counts\n\n(?:- (?:existing|partial|planned|rejected|needs_research): \d+\n)+",
        "## Status counts\n\n"
        "(Fase A snapshot before the 20 verified debug corrections; see `FEATURE_STATUS.json` "
        "for the final counts.)\n\n"
        + "".join(f"- {s}: {data['counts'][s]}\n" for s in STATUSES),
        text,
        count=1,
    )
    text += (
        "\n## Final status counts (post-correction, authoritative)\n\n"
        + "".join(f"- {s}: {data['counts'][s]}\n" for s in STATUSES)
        + "\nSource: `FEATURE_STATUS.json` after applying `.orchestra/results/stage01/corrections.json`.\n"
    )
    audit.write_text(text, encoding="utf-8")

    # Fix 2: repair DAG counters from task files.
    tasks = list((ORCH / "tasks").glob("*.md"))
    done = sum("status: done" in p.read_text(encoding="utf-8") for p in tasks)
    failed = sum("status: failed" in p.read_text(encoding="utf-8") for p in tasks)
    dag = ORCH / "dag.md"
    d = dag.read_text(encoding="utf-8")
    d = re.sub(r'^total_tasks: "?\d+"?', f"total_tasks: {len(tasks)}", d, flags=re.M)
    d = re.sub(r"^completed: \d+", f"completed: {done}", d, flags=re.M)
    d = re.sub(r"^failed: \d+", f"failed: {failed}", d, flags=re.M)
    d = re.sub(r"^status: \w+", "status: done" if done == len(tasks) else "status: running", d, count=1, flags=re.M)
    dag.write_text(d, encoding="utf-8")

    # Fix 3 addendum: reference checker.
    checker = REPO / "tools" / "check_references.py"
    checker.write_text(
        '''#!/usr/bin/env python3
"""Check that explicit path:line references in FEATURE_STATUS.json resolve."""
import json, re, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
data = json.loads((root / "docs/implementation/FEATURE_STATUS.json").read_text())
refs = set()
pat = re.compile(r"([A-Za-z0-9_./-]+\\.(?:py|js|md|html)):(\\d+)")
for v in data["capabilities"].values():
    for field in ("evidence", "notes"):
        for path, line in pat.findall(v.get(field, "")):
            refs.add((path, int(line)))
missing = [f"{p}:{n}" for p, n in sorted(refs) if not (root / p).is_file()]
out_of_range = []
for p, n in sorted(refs):
    f = root / p
    if f.is_file() and n > len(f.read_text(encoding="utf-8", errors="replace").splitlines()):
        out_of_range.append(f"{p}:{n}")
print(f"refs={len(refs)} missing={len(missing)} out_of_range={len(out_of_range)}")
if missing:
    print("missing:", *missing[:20], sep="\\n  ")
if out_of_range:
    print("out_of_range:", *out_of_range[:20], sep="\\n  ")
sys.exit(1 if missing or out_of_range else 0)
''',
        encoding="utf-8",
    )

    hh = datetime.datetime.now().strftime("%H:%M")
    hist = ORCH / "history.md"
    hist.write_text(
        hist.read_text()
        + f"- [{hh}] R1 blocking fixes applied: audit counts synced, DAG repaired, {changed} citations normalised.\n"
    )
    print(json.dumps({"citations_normalised": changed, "counts": data["counts"], "dag_completed": done}))


if __name__ == "__main__":
    main()
