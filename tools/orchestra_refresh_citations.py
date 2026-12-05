#!/usr/bin/env python3
"""Refresh path:line citations whose symbol has moved, using the symbol name.

Matches forms:
  `garbage_intel/git_reporting.py:873` (`track_git`)
  `garbage_intel/git_reporting.py:873` `track_git()`
Only rewrites when the named def/class/test can be found unambiguously.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAT = re.compile(
    r"`([A-Za-z0-9_./-]+\.(?:py|js)):(\d+)`\s*\(?`?([A-Za-z_][A-Za-z0-9_]*)`?\)?"
)


def refresh(text: str) -> tuple[str, int]:
    changed = 0

    def repl(m: re.Match) -> str:
        nonlocal changed
        path, old_line, symbol = m.group(1), int(m.group(2)), m.group(3)
        p = REPO / path
        if not p.is_file():
            for prefix in ("garbage_intel/", "docs/", "tests/"):
                if (REPO / prefix / path).is_file():
                    p = REPO / prefix / path
                    break
        if not p.is_file():
            return m.group(0)
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        matches = [
            i + 1
            for i, line in enumerate(lines)
            if re.match(rf"^\s*(?:def|class|async\s+def)\s+{re.escape(symbol)}\b", line)
        ]
        if len(matches) != 1 or matches[0] == old_line:
            return m.group(0)
        changed += 1
        return m.group(0).replace(f":{old_line}`", f":{matches[0]}`")

    return PAT.sub(repl, text), changed


def main() -> None:
    total = 0
    for rel in ("docs/implementation/FEATURE_STATUS.json", "docs/GIT_REPOSITORY.md",
                "docs/implementation/STAGE01_AUDIT.md", "docs/implementation/MASTER_ROADMAP.md"):
        p = REPO / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        new, n = refresh(text)
        if n:
            p.write_text(new, encoding="utf-8")
        total += n
        print(f"{rel}: {n} citations refreshed")
    print(f"total: {total}")


if __name__ == "__main__":
    main()
