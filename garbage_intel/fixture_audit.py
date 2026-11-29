"""Local, bounded check for real-looking identifiers committed to fixtures (G-1045).

The scan is deliberately conservative: only labelled CPF/CNPJ fields with
valid check digits and a fixed set of credential formats are reported. Text
and gzipped text fixtures are read with hard byte ceilings, so a small
compressed file cannot expand into an unbounded allocation (gzip bomb).
Known synthetic Brazilian examples and obvious placeholders are allowlisted
to keep the signal-to-noise ratio high.

Nothing here resolves a document to a person, queries a service or opens a
network connection. Findings carry a path, a line number and a fixed category
label -- never the suspicious value -- so they can be pasted into a ticket or
a build log safely.
"""

from __future__ import annotations

import gzip
import io
import re
import zlib
from pathlib import Path
from typing import Iterable, NamedTuple

DEFAULT_FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"

# Bytes on disk (or in a compressed member) that the scan will read.
MAX_FIXTURE_BYTES = 8 * 1024 * 1024
# Bytes produced by gzip decompression. Kept separate from the on-disk cap:
# a 9 KiB file can expand to gigabytes, so expansion itself needs a ceiling.
MAX_EXPANDED_BYTES = 8 * 1024 * 1024
# Alias for callers that name the ceiling after the decompressed preview in
# file_intel; both names are honoured if a caller tightens either one.
MAX_DECOMPRESSED_BYTES = MAX_EXPANDED_BYTES
_DECOMPRESS_CHUNK = 64 * 1024


def _expansion_limit() -> int:
    return min(MAX_EXPANDED_BYTES, MAX_DECOMPRESSED_BYTES)

# Each entry is (fixed report label, pattern). The label never comes from the
# matched text, which is what makes a report safe to print. Specific formats
# precede catch-all ones so a key is bucketed once, under its provider.
_CREDENTIAL_FORMATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "aws secret key",
        re.compile(r"(?i)\baws_secret_access_key\b\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b"),
    ),
    (
        "github token",
        re.compile(r"\b(?:gh[pousrb]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("gitlab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    (
        "slack token",
        re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{10,})\b"),
    ),
    ("stripe key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("llm api key", re.compile(r"\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b")),
    ("google api key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("google oauth token", re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("pypi token", re.compile(r"\bpypi-[A-Za-z0-9_-]{40,}\b")),
    ("digitalocean token", re.compile(r"\b(?:dop|doa|dors)_v1_[a-f0-9]{64}\b")),
    ("sendgrid key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("telegram bot token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b")),
    (
        "discord bot token",
        re.compile(r"\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b"),
    ),
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("jwt token", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
)

# Values that documentation and SDK samples use on purpose. Checking the
# match (not the surrounding prose) avoids hiding a real key in a line that
# happens to mention "example".
_PLACEHOLDER_WORDS = (
    "EXAMPLE",
    "SAMPLE",
    "PLACEHOLDER",
    "DUMMY",
    "FAKE",
    "REDACTED",
    "CHANGEME",
    "INSERTKEY",
    "XXXX",
)

# Require the key to be a standalone token and require the label to be a
# standalone key: "prefixAKIA..." and "meucpf:" are not credential findings.
_LABELLED_DOCUMENT = re.compile(
    r"(?i)\b(?P<label>cpf|cnpj)\b[\"']?\s*[:=]\s*[\"']?(?P<value>[0-9./-]{11,20})(?![\w./-])"
)
# Documented synthetic values used by Brazilian API examples. Matching is on
# the full digit string only: adding a teaching example here does not suppress
# any other CPF/CNPJ, valid or invalid.
_SYNTHETIC_DOCUMENTS = frozenset(
    {
        "00000000000191",
        "11144477735",
        "11444777000161",
        "12345678909",  # 123.456.789-09, the canonical CPF teaching example
        "52998224725",
    }
)

# The canonical teaching example above is deliberately also used by the
# checker tests as their "real-looking CPF" sample, so it is only suppressed in
# fixtures that explicitly declare themselves as curated synthetic samples
# (a path component such as ``synthetic.json`` / ``synthetic/``). Elsewhere the
# value is scanned like any other CPF: the allow-list never suppresses a real
# fixture just because it happens to quote a well-known teaching number.
_TEACHING_DOCUMENTS = frozenset({"12345678909"})
_SYNTHETIC_FIXTURE_MARKER = "synthetic"


def _is_curated_synthetic_fixture(path: Path) -> bool:
    """True when the fixture path marks its content as curated synthetic data."""

    return any(_SYNTHETIC_FIXTURE_MARKER in part.lower() for part in path.parts)


_CNPJ_WEIGHTS_12 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_CNPJ_WEIGHTS_13 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)


class FixtureFinding(NamedTuple):
    path: str
    line: int
    kind: str
    detail: str = ""

    @property
    def category(self) -> str:
        """Report bucket: the kind plus an optional fixed format label."""

        return f"{self.kind} ({self.detail})" if self.detail else self.kind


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
        int(digits[12]) == _check_digit(digits[:12], _CNPJ_WEIGHTS_12)
        and int(digits[13]) == _check_digit(digits[:13], _CNPJ_WEIGHTS_13)
    )


def _is_placeholder(match: str) -> bool:
    """True for a sample token such as AKIAIOSFODNN7EXAMPLE or ghp_xxxx...."""

    upper = match.upper()
    if any(word in upper for word in _PLACEHOLDER_WORDS):
        return True
    # All-zero / all-x secret bodies are the other common docs convention.
    tail = re.split(r"[-_]", match)[-1]
    return len(tail) >= 8 and len(set(tail)) == 1 and tail[0] in "0X*"


def _decompress_gzip(data: bytes) -> bytes:
    """Decompress at most MAX_EXPANDED_BYTES; skip unusable fixture members.

    Reading in bounded chunks keeps both the compressed and the expanded
    allocation small. The one-byte probe at the ceiling catches a payload
    that is exactly one byte too large without reading the rest of it.

    Truncated members (EOFError) and damaged but structurally complete members
    (bad CRC / bad deflate with a trailer) are fixtures that cannot be trusted
    and are skipped. A deflate error in a member with no usable payload (no
    trailer, or at most two compressed bytes) is a hard failure: it must not be
    mistaken for a clean scan.
    """

    parts: list[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            while True:
                allowance = _expansion_limit() - total
                chunk = stream.read(min(_DECOMPRESS_CHUNK, allowance + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > _expansion_limit():
                    return b""
                parts.append(chunk)
    except (OSError, EOFError):
        return b""
    except zlib.error:
        # 10-byte header + 8-byte CRC32/ISIZE trailer; an empty deflate stream
        # is two bytes, so <= 20 bytes leaves no usable compressed payload.
        if len(data) <= 10 + 8 + 2:
            raise
        return b""
    return b"".join(parts)


def _read_text(path: Path) -> str:
    # An unreadable path is an error, not an empty fixture: callers must not
    # conclude that a directory is clean because its files could not be read.
    data = path.read_bytes()
    if len(data) > MAX_FIXTURE_BYTES:
        return ""
    if path.suffix.lower() == ".gz":
        data = _decompress_gzip(data)
    if not data or len(data) > MAX_FIXTURE_BYTES or b"\x00" in data:
        return ""  # oversized member, binary fixture or empty file
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""  # binary fixtures (certificates, workbooks) are not scanned


def scan_file(path: Path) -> list[FixtureFinding]:
    """Return findings for one fixture file; no value is ever echoed."""

    findings: list[FixtureFinding] = []
    curated = _is_curated_synthetic_fixture(path)
    for number, line in enumerate(_read_text(path).splitlines(), 1):
        for label, pattern in _CREDENTIAL_FORMATS:
            if any(
                not _is_placeholder(match.group(0)) for match in pattern.finditer(line)
            ):
                findings.append(
                    FixtureFinding(str(path), number, "possible live credential", label)
                )
        for match in _LABELLED_DOCUMENT.finditer(line):
            kind, value = match.group("label").lower(), match.group("value")
            digits = "".join(char for char in value if char.isdigit())
            if digits in _SYNTHETIC_DOCUMENTS and (
                curated or digits not in _TEACHING_DOCUMENTS
            ):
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
        if not root.exists():
            raise FileNotFoundError(f"fixture path does not exist: {root}")
        files = sorted(item for item in root.rglob("*") if item.is_file()) if root.is_dir() else [root]
        for path in files:
            findings.extend(scan_file(path))
    return findings


def format_findings(findings: Iterable[FixtureFinding]) -> str:
    """One line per finding: path, line and reason, never the value."""

    return "\n".join(f"{item.path}:{item.line}: {item.kind}" for item in findings)


def summarize_findings(findings: Iterable[FixtureFinding]) -> dict[str, int]:
    """Count findings by report category (kind plus fixed format label)."""

    counts: dict[str, int] = {}
    for item in findings:
        counts[item.category] = counts.get(item.category, 0) + 1
    return counts


def format_summary(findings: Iterable[FixtureFinding]) -> str:
    """Render the per-type counts appended to a CLI report."""

    counts = summarize_findings(findings)
    if not counts:
        return "By type: none"
    ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return "\n".join(["By type:", *(f"  {label}: {count}" for label, count in ordered)])


def format_report(findings: Iterable[FixtureFinding]) -> str:
    """Full report: finding lines followed by counts per type."""

    items = list(findings)
    blocks = [format_findings(items)] if items else []
    blocks.append(format_summary(items))
    return "\n".join(blocks)
