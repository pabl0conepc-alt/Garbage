#!/usr/bin/env python3
"""Check that explicit path:line references in FEATURE_STATUS.json resolve."""
import json, re, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
data = json.loads((root / "docs/implementation/FEATURE_STATUS.json").read_text())
refs = set()
pat = re.compile(r"([A-Za-z0-9_./-]+\.(?:py|js|md|html)):(\d+)")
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
    print("missing:", *missing[:20], sep="\n  ")
if out_of_range:
    print("out_of_range:", *out_of_range[:20], sep="\n  ")
sys.exit(1 if missing or out_of_range else 0)
