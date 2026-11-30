"""Report real-looking identifiers accidentally included in test fixtures (G-1045).

Usage: python3 tools/check_fixtures.py [path ...]

Defaults to tests/fixtures. Exits 1 when something needs review, 0 when clean.
The check is local and read-only: it never resolves a document to a person,
never queries an external service and never prints the suspicious value.
The report ends with a count of findings per type.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from garbage_intel.fixture_audit import (  # noqa: E402
    DEFAULT_FIXTURES,
    format_report,
    scan_paths,
)


def main() -> int:
    paths = [Path(arg) for arg in sys.argv[1:]] or [DEFAULT_FIXTURES]
    findings = scan_paths(paths)
    print(format_report(findings))
    if not findings:
        print(f"No suspicious fixture content in {len(paths)} path(s).")
        return 0
    print(f"{len(findings)} fixture line(s) need review; values are not printed.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
