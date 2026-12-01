"""Check the backlog ledger against the code that is really in the tree.

Usage: python3 tools/check_feature_status.py [--status existing] [--json]

The ledger (docs/implementation/FEATURE_STATUS.json) collapses the 59,292
proposals of GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md into 732
capabilities and records, for each one, a status and the evidence behind it.
Evidence cites files in backticks, optionally followed by the functions,
classes or tests that prove the claim. This tool re-reads every cited file
and symbol so an "existing" claim cannot silently outlive a rename or a
deletion.

Exits 1 when a capability with the checked status cites a missing file or
symbol, or cites nothing at all; 0 otherwise. Read-only and offline.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "docs" / "implementation" / "FEATURE_STATUS.json"
STATUSES = ("existing", "partial", "planned", "rejected", "needs_research")

_TOKEN = re.compile(r"`([^`]+)`")
_PATH = re.compile(r"^([\w./-]+\.(?:py|js|md|json|c|h|cpp|hpp|rs|html|css|toml|yml|yaml))(?::[\d/,-]+)?$")
_SYMBOL = re.compile(r"^[A-Za-z_][\w.]*(?:\(\))?$")


def _defined(symbol: str, text: str, suffix: str) -> bool:
    name = symbol.rstrip("()").split(".")[-1]
    if suffix == ".py":
        pattern = rf"(?m)^\s*(?:async\s+def|def|class)\s+{re.escape(name)}\b|^\s*{re.escape(name)}\s*[:=]"
        if re.search(pattern, text):
            return True
    return re.search(rf"\b{re.escape(name)}\b", text) is not None


def check_evidence(evidence: str, root: Path = ROOT) -> dict:
    """Return the cited files and symbols, and those that no longer exist."""
    files: list[str] = []
    missing_files: list[str] = []
    missing_symbols: list[str] = []
    resolved_root = root.resolve()
    texts: dict[str, str | None] = {}

    def load(rel: str) -> str | None:
        if rel not in texts:
            candidate = (resolved_root / rel).resolve()
            if resolved_root not in candidate.parents or not candidate.is_file():
                texts[rel] = None
            else:
                texts[rel] = candidate.read_text(encoding="utf-8", errors="replace")
        return texts[rel]

    tokens = [(m.group(1).strip(), m.start(), m.end()) for m in _TOKEN.finditer(evidence or "")]
    current: str | None = None
    for index, (token, _start, end) in enumerate(tokens):
        path_match = _PATH.match(token)
        if path_match:
            rel = path_match.group(1)
            files.append(rel)
            if load(rel) is None:
                if rel not in missing_files:
                    missing_files.append(rel)
                current = None
            else:
                current = rel
            continue
        if not _SYMBOL.match(token):
            continue
        # "`symbol` (`path:line`)" names the file after the symbol.
        owner = current
        if index + 1 < len(tokens):
            following, next_start, _ = tokens[index + 1]
            gap = (evidence or "")[end:next_start]
            next_path = _PATH.match(following)
            if next_path and re.fullmatch(r"\s*\(\s*", gap):
                owner = next_path.group(1)
        if owner is None:
            continue
        text = load(owner)
        if text is not None and not _defined(token, text, Path(owner).suffix):
            missing_symbols.append(f"{owner}::{token}")
    return {"files": files, "missing_files": missing_files, "missing_symbols": missing_symbols}


def check_ledger(ledger: dict, status: str = "existing", root: Path = ROOT) -> list[dict]:
    """Problems for every capability with ``status``; empty when all evidence holds."""
    problems = []
    for name, entry in sorted(ledger.get("capabilities", {}).items()):
        if entry.get("status") not in STATUSES:
            problems.append({"capability": name, "reason": "UNKNOWN_STATUS", "detail": [str(entry.get("status"))]})
            continue
        if entry.get("status") != status:
            continue
        result = check_evidence(entry.get("evidence", ""), root)
        if not result["files"]:
            problems.append({"capability": name, "reason": "NO_EVIDENCE", "detail": []})
        if result["missing_files"]:
            problems.append({"capability": name, "reason": "MISSING_FILE", "detail": result["missing_files"]})
        if result["missing_symbols"]:
            problems.append({"capability": name, "reason": "MISSING_SYMBOL", "detail": result["missing_symbols"]})
    return problems


def summary(ledger: dict) -> dict:
    counts = {status: 0 for status in STATUSES}
    for entry in ledger.get("capabilities", {}).values():
        counts[entry.get("status")] = counts.get(entry.get("status"), 0) + 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--status", default="existing", choices=STATUSES)
    parser.add_argument("--ledger", default=str(LEDGER))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    ledger = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
    problems = check_ledger(ledger, args.status)
    if args.json:
        print(json.dumps({"counts": summary(ledger), "problems": problems}, ensure_ascii=False, indent=1))
    else:
        counts = summary(ledger)
        print(" / ".join(f"{counts[s]} {s}" for s in STATUSES) + f" (total {sum(counts.values())})")
        for problem in problems:
            print(f"{problem['reason']}: {problem['capability']}: {', '.join(problem['detail'])}")
        print(f"{len(problems)} problem(s) in capabilities marked {args.status}.")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
