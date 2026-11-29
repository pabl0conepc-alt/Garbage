"""Check that the documented current test counts agree (G-0000 CI guard).

Usage: python3 tools/check_test_count_docs.py [README.md docs/TESTING.md]

Only the two files that claim a *current* suite result are compared:
``README.md`` (Testing section) and ``docs/TESTING.md`` (Current result).
Dated snapshots such as ``docs/AUDITORIA_PLATAFORMA.md`` and ``docs/ROADMAP.md``
record historical baselines and are intentionally out of scope.

The check is local and read-only: no test is executed, no service is contacted
and no file is changed. It exits 1 when a claim is missing, ambiguous or
contradictory, 0 when the documentation is consistent.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATHS = (ROOT / "README.md", ROOT / "docs" / "TESTING.md")

# Matches "**505 tests run, OK (14 skipped)**" and
# "**505 tests run: OK (14 skipped)**" in the current-result claims.
RESULT = re.compile(r"\*\*(?P<run>\d+) tests run[,:] OK \((?P<skipped>\d+) skipped\)\*\*")
PASSED = re.compile(r"(?P<passed>\d+) executed and passed")


def parse_current_count(text: str) -> tuple[int, int] | None:
    """Return (tests run, skipped) from one current-result claim, if unique."""
    matches = RESULT.findall(text)
    if len(matches) != 1:
        return None
    run, skipped = matches[0]
    return int(run), int(skipped)


def check(paths: tuple[Path, ...] | list[Path]) -> list[str]:
    """Return a list of documentation problems; empty means consistent."""
    problems: list[str] = []
    claims: dict[str, tuple[int, int]] = {}
    for path in paths:
        label = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append(f"{label}: cannot read file: {exc}")
            continue
        claim = parse_current_count(text)
        if claim is None:
            problems.append(
                f"{label}: expected exactly one '**N tests run, OK (N skipped)**' claim"
            )
            continue
        claims[label] = claim
        run, skipped = claim
        if skipped > run:
            problems.append(f"{label}: skipped ({skipped}) exceeds tests run ({run})")
        passed = PASSED.search(text)
        if passed and int(passed.group("passed")) + skipped != run:
            problems.append(
                f"{label}: {passed.group('passed')} passed + {skipped} skipped "
                f"does not match {run} tests run"
            )

    if len(claims) > 1:
        first_label, first = next(iter(claims.items()))
        for label, claim in list(claims.items())[1:]:
            if claim != first:
                problems.append(
                    f"test count divergence: {first_label} says {first[0]} run / "
                    f"{first[1]} skipped, {label} says {claim[0]} run / "
                    f"{claim[1]} skipped"
                )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        type=Path,
        nargs="*",
        default=list(DEFAULT_PATHS),
        help="documents with current-result claims (default: README.md and docs/TESTING.md)",
    )
    args = parser.parse_args(argv)
    paths = [path.resolve() for path in args.paths]

    problems = check(paths)
    if problems:
        for problem in problems:
            print(f"check_test_count_docs: {problem}", file=sys.stderr)
        return 1
    claims = ", ".join(
        f"{path.name}: {claim[0]} run / {claim[1]} skipped"
        for path, claim in zip(paths, (parse_current_count(p.read_text(encoding="utf-8")) for p in paths))
    )
    print(f"Documented test counts agree ({claims}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
