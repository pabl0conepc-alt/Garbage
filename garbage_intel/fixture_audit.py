"""Local check for real-looking identifiers accidentally committed to fixtures (G-1045).

The scan is deliberately conservative: it only looks at text fixtures, only at
labelled CPF/CNPJ fields whose check digits are valid, and at a short list of
well-known credential prefixes. It never resolves a document to a person,
queries a service or opens a network connection; it just tells the analyst
which fixture line deserves a second look before it is shared.
"""

from __future__ import annotations

import gzip
import io
import re
import zlib
from pathlib import Path
from typing import Iterable, NamedTuple

DEFAULT_FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
MAX_FIXTURE_BYTES = 8 * 1024 * 1024

# Credential prefixes that are meaningful only when they are live. Synthetic
# fixtures use short placeholders ("key", "c" * 48), never these shapes.
_CREDENTIAL = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:live|proj|ant)-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,})"
)
_LABELLED_DOCUMENT = re.compile(
    r"(?i)[\"']?(cpf|cnpj)[\"']?\s*[:=]\s*[\"']?([0-9./-]{11,20})"
)
# Documented synthetic values used by Brazilian API examples.
_SYNTHETIC_DOCUMENTS = frozenset({"00000000000191", "11144477735", "52998224725"})

_CNJP_WEIGHTS_12 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_CNJP_WEIGHTS_13 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)


class FixtureFinding(NamedTuple):
    path: str
    line: int
    kind: str


def _check_digit(digits: str, weights: tuple[int, ...]) -> int:
    total = sum(int(char) * weight for char, weight in zip(digits, weights))
    remainder = total % 11
    return 0 if remainder < 2 else 11 - remainder


def is_valid_cpf(value: str) -> bool:
    """True when an 11-digit string has both CPF check digits right."""
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    return (
        int(digits[9]) == _check_digit(digits[:9], tuple(range(10, 1, -1)))
        and int(digits[10]) == _check_digit(digits[:10], tuple(range(11, 1, -1)))
    )


def is_valid_cnpj(value: str) -> bool:
    """True when a 14-digit string has both CNPJ check digits right."""
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    return (
        int(digits[12]) == _check_digit(digits[:12], _CNJP_WEIGHTS_12)
        and int(digits[13]) == _check_digit(digits[:13], _CNJP_WEIGHTS_13)
    )


def _read_text(path: Path) -> str:
    data = path.read_bytes()
    if len(data) > MAX_FIXTURE_BYTES:
        return ""
    if path.suffix == ".gz":
        try:
            # Stream with a hard output cap: a tiny gzip bomb must not expand
            # into an unbounded allocation before the size check below.
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = stream.read(MAX_FIXTURE_BYTES + 1)
        except (OSError, EOFError, zlib.error):
            return ""
    if len(data) > MAX_FIXTURE_BYTES:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""  # binary fixtures (certificates, workbooks) are not scanned


def scan_file(path: Path) -> list[FixtureFinding]:
    """Return findings for one fixture file; no value is ever echoed."""
    findings: list[FixtureFinding] = []
    for number, line in enumerate(_read_text(path).splitlines(), 1):
        if _CREDENTIAL.search(line):
            findings.append(FixtureFinding(str(path), number, "possible live credential"))
        for match in _LABELLED_DOCUMENT.finditer(line):
            kind, value = match.group(1).lower(), match.group(2)
            digits = "".join(char for char in value if char.isdigit())
            if digits in _SYNTHETIC_DOCUMENTS:
                continue
            valid = is_valid_cpf(digits) if kind == "cpf" else is_valid_cnpj(digits)
            if valid:
                findings.append(FixtureFinding(str(path), number, f"valid-looking {kind}"))
    return findings


def scan_paths(paths: Iterable[Path]) -> list[FixtureFinding]:
    """Scan files under the given paths (files or directories)."""
    findings: list[FixtureFinding] = []
    for root in paths:
        root = Path(root)
        files = sorted(item for item in root.rglob("*") if item.is_file()) if root.is_dir() else [root]
        for path in files:
            findings.extend(scan_file(path))
    return findings


def format_findings(findings: Iterable[FixtureFinding]) -> str:
    return "\n".join(f"{item.path}:{item.line}: {item.kind}" for item in findings)
