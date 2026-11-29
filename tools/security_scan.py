"""Read-only, standard-library-only security scan of this repository.

Usage:
    python3 tools/security_scan.py [path ...]
    python3 tools/security_scan.py --min-severity HIGH --json

With no arguments the script scans the repository root. It never opens a
network connection, never executes the code it inspects and never echoes the
source text that triggered a rule: findings contain only severity, path, line,
rule id and a fixed explanation. Exit status is 1 when at least one finding
meets ``--min-severity`` (LOW by default), 0 otherwise.

Rules:
    SECRET_001  credential-shaped token in plaintext            HIGH
    SECRET_002  private key block in plaintext                  HIGH
    SECRET_003  hardcoded secret in a literal assignment        MEDIUM
    XXE_001     XML parser without a DTD/entity guard            HIGH
    XXE_002     XML parser with entity resolution enabled        HIGH
    EVAL_001    eval/exec/innerHTML on externally named data     HIGH
    EVAL_002    dynamic code execution / HTML injection sink     MEDIUM
    PATH_001    path built from externally named data            HIGH/MEDIUM
    PATH_002    literal parent-directory segment in a path       HIGH
    GUARD_001   network I/O without an offline_guard hook        HIGH
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Iterable, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 2 * 1024 * 1024

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
SEVERITIES = tuple(sorted(SEVERITY_RANK, key=SEVERITY_RANK.get))

SKIP_DIRS = frozenset(
    {".git", "__pycache__", "node_modules", "dist", "build", ".venv", "venv", ".worktrees"}
)
TEXT_SUFFIXES = frozenset(
    {
        ".py", ".js", ".html", ".json", ".md", ".txt", ".toml", ".ini", ".cfg",
        ".yaml", ".yml", ".sh", ".env", ".csv", ".svg", ".xml",
    }
)

# Credential shapes are matched only when the prefix and length are right;
# synthetic placeholders used in fixtures do not have these shapes.
_CREDENTIAL = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:live|proj|ant)-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,})\b"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret|token|passwd|password|authorization|"
    r"bearer|client[_-]?secret|access[_-]?key)\b\s*[:=]\s*([\"'])([^\n\"']{12,})\1"
)
_PLACEHOLDERS = frozenset(
    {
        "changeme", "change-me", "placeholder", "example", "sample", "dummy",
        "redacted", "your-api-key-here", "your-token-here", "not-a-real-key",
        "true", "false", "none", "null",
    }
)

_XML_ROOTS = ("xml.", "lxml.", "ElementTree.", "ET.", "minidom.", "expat.", "etree.")
_XML_METHODS = frozenset({"parse", "fromstring", "parseString", "ParserCreate", "XMLParser"})
_XML_GUARDS = (
    "defusedxml", "resolve_entities=False", "forbid_dtd", "no_network",
    "_DTD", "<!DOCTYPE", "<!ENTITY", "DOCTYPE",
)
_ENTITY_FLAGS = frozenset({"resolve_entities", "dtd_validation", "load_dtd", "attribute_defaults"})

_EXTERNAL_TOKENS = frozenset(
    {
        "request", "payload", "input", "data", "body", "text", "raw", "content",
        "user", "param", "params", "query", "form", "cookie", "header", "headers",
        "response", "read", "loads", "b64decode", "decode", "environ", "argv",
        "fetch", "download", "upload", "filename", "file_name", "value", "arg",
        "item", "row", "message", "value", "external", "untrusted",
    }
)
_EVAL_CALLS = frozenset({"eval", "exec", "builtins.eval", "builtins.exec"})

_PATH_CALLS = frozenset(
    {
        "open", "os.path.join", "pathlib.Path", "Path", "read_text", "write_text",
        "read_bytes", "write_bytes", "send_file", "send_from_directory",
        "shutil.copy", "shutil.move", "os.remove", "os.unlink",
    }
)
_PATH_EXTERNAL = frozenset(
    {
        "request", "payload", "param", "params", "query", "filename", "file_name",
        "name", "user", "input", "data", "path", "slug", "arg", "args", "header",
        "form", "id", "value", "target", "source", "raw", "text", "body",
        "download", "upload", "entry", "member", "key", "href", "url",
    }
)
_PATH_GUARDS = (
    ".resolve(", "realpath", "basename", "secure_filename", "is_relative_to",
    "relative_to", "commonpath", "normpath", "startswith(", "fullmatch",
    "ALLOWED", "validate_", "safe_", "clean_", "choice(",
)

_NETWORK_SHORTS = frozenset(
    {
        "urlopen", "urlretrieve", "get", "post", "put", "delete", "request",
        "HTTPConnection", "HTTPSConnection", "create_connection", "socket",
        "getaddrinfo", "connect",
    }
)
_NETWORK_ROOTS = ("urllib.", "requests.", "httpx.", "http.client", "socket.")
_GUARD_MODULES = frozenset({"offline_guard.py", "net.py", "plugin_runner.py"})
_GUARD_TOKENS = ("offline_guard", "assert_network_allowed", "egress_log", "get_guard")
_LOCAL_TOKENS = ("AF_UNIX", "127.0.0.1", "localhost", "::1", "is_local_endpoint", "loopback")

_JS_EVAL = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_JS_HTML = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write\s*\("
)
_JS_EXTERNAL = re.compile(
    r"(?i)\b(?:fetch|response|data|payload|text|json|request|param|query|location|"
    r"search|input|user|localStorage|XMLHttpRequest|body|value|href|hash)\b"
)


class Finding(NamedTuple):
    """One review item. Reasons are fixed strings; no source value is stored."""

    severity: str
    path: str
    line: int
    rule: str
    reason: str


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDERS or len(set(lowered)) <= 3:
        return True
    return lowered.startswith(("http://", "https://", "$", "${", "os.", "self.", "config.", "settings."))


def _scan_text_line(path: Path, number: int, line: str) -> list[Finding]:
    findings: list[Finding] = []
    if _CREDENTIAL.search(line):
        findings.append(
            Finding("HIGH", str(path), number, "SECRET_001", "credential-shaped token (value withheld)")
        )
    if _PRIVATE_KEY.search(line):
        findings.append(
            Finding("HIGH", str(path), number, "SECRET_002", "private key block (value withheld)")
        )
    for match in _SECRET_ASSIGNMENT.finditer(line):
        if not _is_placeholder(match.group(2)):
            findings.append(
                Finding("MEDIUM", str(path), number, "SECRET_003", "hardcoded secret literal (value withheld)")
            )
    if path.suffix in {".js", ".html"}:
        if _JS_EVAL.search(line):
            severity = "HIGH" if _JS_EXTERNAL.search(line) else "MEDIUM"
            rule = "EVAL_001" if severity == "HIGH" else "EVAL_002"
            findings.append(Finding(severity, str(path), number, rule, "dynamic code execution sink"))
        if _JS_HTML.search(line):
            severity = "HIGH" if _JS_EXTERNAL.search(line) else "MEDIUM"
            rule = "EVAL_001" if severity == "HIGH" else "EVAL_002"
            findings.append(Finding(severity, str(path), number, rule, "HTML injection sink"))
    return findings


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _argument_tokens(call: ast.Call) -> tuple[set[str], set[str]]:
    """Return (identifier tokens, string constants) found in call arguments."""
    names: set[str] = set()
    literals: set[str] = set()
    for argument in [*call.args, *(keyword.value for keyword in call.keywords)]:
        for node in ast.walk(argument):
            if isinstance(node, ast.Name):
                names.add(node.id.lower())
            elif isinstance(node, ast.Attribute):
                names.add(node.attr.lower())
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                literals.add(node.value.lower())
    return names, literals


class _PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, path: Path, text: str):
        self.path = path
        self.findings: list[Finding] = []
        self.xml_guarded = any(token in text for token in _XML_GUARDS)
        self.guard_hooks = any(token in text for token in _GUARD_TOKENS)
        self.local_only = any(token in text for token in _LOCAL_TOKENS)
        self.path_guarded = any(token in text for token in _PATH_GUARDS)
        self.exempt = path.name in _GUARD_MODULES

    def _add(self, severity: str, node: ast.AST, rule: str, reason: str) -> None:
        self.findings.append(
            Finding(severity, str(self.path), getattr(node, "lineno", 1), rule, reason)
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        short = name.rsplit(".", 1)[-1]
        names, literals = _argument_tokens(node)

        if short in _XML_METHODS and name.startswith(_XML_ROOTS):
            enabled = any(
                keyword.arg in _ENTITY_FLAGS
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            if enabled:
                self._add("HIGH", node, "XXE_002", "XML entity resolution explicitly enabled")
            elif not self.xml_guarded:
                self._add("HIGH", node, "XXE_001", "XML parser without a DTD/entity guard")

        if name in _EVAL_CALLS:
            external = bool(names & _EXTERNAL_TOKENS or literals & _EXTERNAL_TOKENS)
            severity = "HIGH" if external else "MEDIUM"
            self._add(
                severity, node, "EVAL_001" if external else "EVAL_002",
                "dynamic code execution on externally named data" if external else "dynamic code execution sink",
            )

        if name in _PATH_CALLS or (short == "join" and name.startswith("os.path")):
            traversal = any(".." + "/" in item or ".." + "\\" in item for item in literals)
            if traversal:
                self._add("HIGH", node, "PATH_002", "parent-directory segment in a path argument")
            elif names & _PATH_EXTERNAL or literals & _PATH_EXTERNAL:
                self._add(
                    "MEDIUM" if self.path_guarded else "HIGH", node, "PATH_001",
                    "path built from externally named data; verify containment",
                )

        bare_network = {"urlopen", "urlretrieve", "create_connection", "getaddrinfo", "connect"}
        if (
            short in _NETWORK_SHORTS
            and (name.startswith(_NETWORK_ROOTS) or name in bare_network)
            and not self.exempt
            and not self.guard_hooks
            and not self.local_only
        ):
            self._add("HIGH", node, "GUARD_001", "network I/O without an offline_guard hook (G-1035)")

        self.generic_visit(node)


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None  # binary, unreadable or oversized files are not scanned


def _skipped(path: Path) -> bool:
    if path.suffix not in TEXT_SUFFIXES or path.name.endswith(".min.js"):
        return True
    return any(part in SKIP_DIRS for part in path.parts)


def scan_file(path: Path) -> list[Finding]:
    """Return findings for one file, in source order; values are never echoed."""
    path = Path(path)
    if _skipped(path):
        return []
    text = _read_text(path)
    if text is None:
        return []
    findings = [
        finding
        for number, line in enumerate(text.splitlines(), 1)
        for finding in _scan_text_line(path, number, line)
    ]
    if path.suffix == ".py":
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            return _dedupe(findings)
        analyzer = _PythonAnalyzer(path, text)
        analyzer.visit(tree)
        findings.extend(analyzer.findings)
    return _dedupe(findings)


def scan_paths(paths: Iterable[Path]) -> list[Finding]:
    """Scan files and directories under the given paths."""
    findings: list[Finding] = []
    for root in paths:
        root = Path(root)
        files = (item for item in root.rglob("*") if item.is_file()) if root.is_dir() else [root]
        for path in sorted(files):
            if not _skipped(path):
                findings.extend(scan_file(path))
    return _dedupe(findings)


def scan_repository(root: Path | None = None) -> list[Finding]:
    """Scan the repository itself without touching the network."""
    return scan_paths([Path(root) if root else ROOT])


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    unique = dict.fromkeys(findings)
    return sorted(
        unique,
        key=lambda item: (-SEVERITY_RANK[item.severity], item.path, item.line, item.rule),
    )


def format_findings(findings: Iterable[Finding]) -> str:
    """Render findings as ``path:line: [SEVERITY] rule: reason`` lines."""
    return "\n".join(
        f"{item.path}:{item.line}: [{item.severity}] {item.rule}: {item.reason}"
        for item in _dedupe(findings)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path, help="files/directories (default: repository root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="LOW", help="minimum severity to report")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text lines")
    args = parser.parse_args(argv)

    findings = scan_paths(args.paths or [ROOT])
    threshold = SEVERITY_RANK[args.min_severity]
    visible = [item for item in findings if SEVERITY_RANK[item.severity] >= threshold]

    if args.json:
        print(json.dumps([item._asdict() for item in visible], ensure_ascii=False, indent=2))
    else:
        print(format_findings(visible) or "No findings.")
    return 1 if visible else 0


if __name__ == "__main__":
    raise SystemExit(main())
