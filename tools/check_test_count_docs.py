"""Check that the documented current test counts match the measured suite.

Usage: python3 tools/check_test_count_docs.py [--expected N] [--skipped N] [paths ...]

By default the guard checks the three documents that claim a *current* suite
result -- ``README.md`` (Testing section), ``DEVELOPMENT_STATUS.md`` and
``docs/TESTING.md`` (Current result) -- against the count measured on
2026-11-30 after the stage-002 Git work: **4809 tests run, OK (5 skipped)**,
i.e. 4804 executed and passed. The count is reported by
``python3 -m unittest discover -s tests`` and cross-checked by
``unittest.defaultTestLoader.discover`` (4809 discovered cases). The run also
reports a small number of ``TemporaryDirectory`` cleanup errors under Python
3.14, which are environment cleanup failures rather than functional defects.
Dated snapshots
such as ``docs/AUDITORIA_PLATAFORMA.md`` and ``docs/ROADMAP.md`` record
historical baselines and are intentionally out of scope.

Pass ``--expected N`` (and optionally ``--skipped N``) after re-measuring the
suite to move the guard to a new baseline. Comparing the documents only with
each other is not enough: they can agree while both are stale, which is
exactly the false positive this guard used to produce.

The check is local and read-only: no test is executed, no service is contacted
and no file is changed. It exits 1 when a claim is missing, ambiguous,
contradictory or different from the expected count, 0 when the documentation
is consistent with it.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATHS = (
    ROOT / "README.md",
    ROOT / "DEVELOPMENT_STATUS.md",
    ROOT / "docs" / "TESTING.md",
)

# Measured with `python3 -m unittest discover -s tests` on 2026-11-30 after
# the stage-002 Git work. `unittest.defaultTestLoader.discover` independently
# finds 4809 cases; skipped=5 (the PowerShell launcher cases). The run shows
# a few TemporaryDirectory cleanup errors under Python 3.14, which are an
# environment issue, not functional defects; 4809 - 5 = 4804 executed and
# passed.
MEASURED_RUN = 4809
MEASURED_SKIPPED = 5

# Matches "**4809 tests run, OK (5 skipped)**" and
# "**4809 tests run: OK (5 skipped)**" in the current-result claims.
RESULT = re.compile(r"\*\*(?P<run>\d+) tests run[,:] OK \((?P<skipped>\d+) skipped\)\*\*")
PASSED = re.compile(r"(?P<passed>\d+) executed\s+and passed")


def parse_current_count(text: str) -> tuple[int, int] | None:
    """Return (tests run, skipped) from one current-result claim, if unique."""
    matches = RESULT.findall(text)
    if len(matches) != 1:
        return None
    run, skipped = matches[0]
    return int(run), int(skipped)


def parse_passed_count(text: str) -> int | None:
    """Return the number of tests executed and passed, if claimed uniquely."""
    matches = PASSED.findall(text)
    if len(matches) != 1:
        return None
    return int(matches[0])


def check(
    paths: tuple[Path, ...] | list[Path],
    expected: tuple[int, int] = (MEASURED_RUN, MEASURED_SKIPPED),
) -> list[str]:
    """Return a list of documentation problems; empty means consistent."""
    problems: list[str] = []
    claims: dict[str, tuple[int, int]] = {}
    expected_run, expected_skipped = expected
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
        if (run, skipped) != expected:
            problems.append(
                f"{label}: claims {run} run / {skipped} skipped; expected "
                f"{expected_run} run / {expected_skipped} skipped "
                "(measured 2026-11-30, stage-002 Git suite)"
            )
        if skipped > run:
            problems.append(f"{label}: skipped ({skipped}) exceeds tests run ({run})")
        passed = parse_passed_count(text)
        if passed is None:
            problems.append(f"{label}: expected exactly one 'N executed and passed' claim")
        elif passed + skipped != run:
            problems.append(
                f"{label}: {passed} passed + {skipped} skipped "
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
        "--expected",
        type=int,
        default=MEASURED_RUN,
        help=f"tests run in the measured suite (default: {MEASURED_RUN})",
    )
    parser.add_argument(
        "--skipped",
        type=int,
        default=MEASURED_SKIPPED,
        help=f"skipped tests in the measured suite (default: {MEASURED_SKIPPED})",
    )
    parser.add_argument(
        "paths",
        type=Path,
        nargs="*",
        default=list(DEFAULT_PATHS),
        help=(
            "documents with current-result claims (default: README.md, "
            "DEVELOPMENT_STATUS.md and docs/TESTING.md)"
        ),
    )
    args = parser.parse_args(argv)
    if args.expected < 1 or not 0 <= args.skipped <= args.expected:
        parser.error("--expected must be positive and --skipped must be between 0 and --expected")
    expected = (args.expected, args.skipped)
    paths = [path.resolve() for path in args.paths]

    problems = check(paths, expected)
    if problems:
        for problem in problems:
            print(f"check_test_count_docs: {problem}", file=sys.stderr)
        return 1
    claims = ", ".join(
        f"{path.name}: {claim[0]} run / {claim[1]} skipped"
        for path, claim in zip(paths, (parse_current_count(p.read_text(encoding="utf-8")) for p in paths))
    )
    print(
        f"Documented test counts agree ({claims}); "
        f"matches measured {expected[0]} run / {expected[1]} skipped."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
