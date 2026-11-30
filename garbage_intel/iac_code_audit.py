"""Offline audit of IaC, pipelines and code-review artefacts (catalogue area 15).

Covers G-0726 through G-0750: importing ansible-lint, Conftest, Hadolint,
Gitleaks and TruffleHog exports; statically reading Ansible playbooks,
Kubernetes manifests, Helm releases, Rego policies, Dockerfiles, Compose
files, CI workflows and Git diffs; and reporting secrets, licences, ASVS
coverage and pull-request changes.

Everything is stdlib-only, synchronous and inert:

* no subprocess, shell, network or remote Git access;
* no tool is executed -- reports supplied by the caller are only parsed;
* files are opened read-only beneath a supplied root (or supplied as text);
* secret values are masked at discovery time and never copied into a finding,
  log string or exported report.

The helpers return plain JSON-serialisable dictionaries and never touch the
application database or public API.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from .errors import ValidationError

__all__ = [
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "MAX_FINDINGS",
    "REDACTED",
    "ScannedFile",
    "mask_secret",
    "redact_text",
    "collect_files",
    "import_ansible_lint",
    "analyze_playbooks",
    "validate_k8s_manifest",
    "compare_helm_releases",
    "analyze_rego",
    "import_conftest",
    "analyze_dockerfile_policies",
    "detect_dockerfile_privilege",
    "import_hadolint",
    "analyze_compose_exposure", "analyze_compose",
    "inventory_iac_dependencies",
    "iac_drift_map",
    "scan_secrets",
    "export_secret_findings",
    "import_secret_reports",
    "compare_secret_findings",
    "detect_external_endpoints",
    "list_header_policies",
    "analyze_ci_workflow",
    "detect_unpinned_downloads",
    "detect_mutable_ci_images",
    "license_report",
    "map_asvs",
    "security_pr_view",
    "parse_git_diff",
    "findings_in_diff",
]

MAX_FILES = 500
MAX_FILE_BYTES = 2_000_000
MAX_TEXT_CHARS = 1_000_000
MAX_FINDINGS = 500
MAX_LINE_CHARS = 300
MAX_YAML_LINES = 20_000
REDACTED = "[REDACTED]"

_CONFIG_EXTENSIONS = frozenset(
    {
        ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg",
        ".env", ".properties", ".tf", ".tfvars", ".xml", ".hcl", ".nix",
    }
)
_CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".rb",
     ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".sh", ".bash",
     ".ps1", ".yml", ".yaml", ".json", ".toml", ".tf", ".tfvars", ".xml",
     ".ini", ".conf", ".cfg", ".env", ".properties"}
)
_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
            r"secret[_-]?key|auth[_-]?token|access[_-]?token|token)\b\s*[:=]\s*"
            r"[\"']?([^\s\"',;}{]{4,200})"
        ),
    ),
    ("url_userinfo", re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,11}://([^/@\s]+)@")),
    ("url_query_secret", re.compile(r"(?i)[?&](?:token|api[_-]?key|password|secret)=([^&#\s]+)")),
)
_SECRET_GROUP = frozenset(
    {"credential_assignment", "url_userinfo", "url_query_secret"}
)
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>)\]]+")
_ARCHIVE = re.compile(
    r"(?i)\.(?:exe|msi|zip|tar(?:\.gz|\.bz2|\.xz)?|tgz|deb|rpm|dmg|pkg|"
    r"whl|jar|bin|sh|pyz)(?:[?#]|$)"
)
_INSTRUCTION = re.compile(r"^\s*([A-Za-z_]+)\s+(.*)$")
_ENVIRONMENTS = frozenset(
    {"dev", "development", "staging", "stage", "qa", "test", "prod",
     "production", "preview", "sandbox", "local"}
)
_ASVS_MAP = (
    (("sql injection", "sqli", "sqlmap"), "V5.3.4",
     "Input Validation: parameterised queries"),
    (("xss", "cross-site scripting"), "V5.3.3",
     "Input Validation: output encoding"),
    (("csrf", "cross-site request forgery"), "V4.2.2",
     "Access Control: anti-CSRF tokens"),
    (("command injection", "os command", "subprocess shell"), "V5.3.8",
     "Input Validation: OS command injection"),
    (("path traversal", "directory traversal", "../"), "V5.3.9",
     "Input Validation: path traversal"),
    (("deserial", "pickle", "yaml.load"), "V5.5.1",
     "Input Validation: deserialisation"),
    (("hardcoded password", "hard-coded password", "hardcoded secret"), "V6.4.1",
     "Cryptography: no hard-coded secrets"),
    (("weak password", "password policy"), "V2.1.4",
     "Authentication: password complexity"),
    (("weak hash", "md5", "sha1"), "V6.2.1",
     "Cryptography: strong algorithms"),
    (("tls", "certificate", "https only"), "V9.1.1",
     "Communications: TLS validation"),
    (("authorization", "broken access", "idor"), "V4.1.1",
     "Access Control: enforce authorisation"),
    (("authentication", "jwt", "session"), "V3.2.1",
     "Authentication: session management"),
    (("file upload", "unrestricted upload"), "V12.10.3",
     "Files: uploaded file validation"),
    (("dependency", "outdated package", "vulnerable library"), "V14.2.1",
     "Configuration: dependency inventory"),
    (("cors", "content-security-policy", "csp", "x-frame-options"), "V14.4.3",
     "Configuration: security headers"),
    (("log injection", "log forging"), "V7.1.1",
     "Error Handling: sanitised logging"),
    (("secret in log", "sensitive information in log"), "V8.2.2",
     "Data Protection: sensitive data in logs"),
    (("ssrf", "server-side request forgery"), "V5.3.10",
     "Input Validation: SSRF"),
    (("privilege", "privileged container", "become"), "V4.1.5",
     "Access Control: least privilege"),
    (("rate limit", "brute force"), "V2.2.1",
     "Authentication: anti-automation"),
)


# ---------------------------------------------------------------------------
# Small shared utilities
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ScannedFile:
    """A bounded, read-only text snapshot of one supplied file."""

    path: str
    text: str


def _text(value: Any, limit: int = MAX_LINE_CHARS) -> str:
    if not isinstance(value, str):
        return ""
    clean = value.replace("\x00", "")
    return clean[:limit]


def _port_text(value: Any) -> str:
    """Render a numeric or string port/target as bounded text (G-0735)."""
    if value is None or isinstance(value, bool):
        return ""
    return _text(str(value), 100)


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _as_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    return value


def _as_list(value: Any, label: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("results", "findings", "matches", "issues", "violations"):
            if isinstance(value.get(key), list):
                return value[key]
    raise ValidationError(f"{label} must be a list of objects")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _content_key(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _count(items: Iterable[Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for item in items:
        key = str(item)
        totals[key] = totals.get(key, 0) + 1
    return dict(sorted(totals.items()))


def mask_secret(value: Any) -> str:
    """Return a non-reversible display form of ``value`` (G-0739).

    Short values are replaced completely. Longer values keep at most two
    leading and two trailing characters plus a fixed-length mask; the result
    is therefore never the original secret. ``None``/non-strings yield the
    redaction marker only.
    """
    if not isinstance(value, str):
        return REDACTED
    if "\x00" in value:
        value = value.replace("\x00", "")
    if len(value) <= 6:
        return REDACTED
    stars = "*" * min(8, max(4, len(value) - 4))
    masked = f"{value[:2]}{stars}{value[-2:]}"
    return REDACTED if masked == value else masked


def redact_text(text: Any) -> str:
    """Replace every locally recognised secret in ``text`` with a mask."""
    source = _text(text, MAX_TEXT_CHARS)
    for name, pattern in _SECRET_PATTERNS:
        group = 1 if name in _SECRET_GROUP else 0

        def substitute(match: re.Match[str]) -> str:
            whole = match.group(0)
            if group == 0:
                return mask_secret(whole)
            found = match.group(group)
            if not found:
                return mask_secret(whole)
            # Replace only the captured value. ``str.replace`` would hit the
            # first identical token -- often the *key* in ``password=password``
            # -- leaving the real secret intact in the evidence.
            start = match.start(group) - match.start(0)
            end = match.end(group) - match.start(0)
            if start < 0 or end > len(whole) or start >= end:
                return mask_secret(whole)
            return whole[:start] + mask_secret(found) + whole[end:]

        source = pattern.sub(substitute, source)
    return source


def collect_files(
    source: Any,
    *,
    extensions: Iterable[str] | None = None,
    max_files: int = MAX_FILES,
    max_bytes: int = MAX_FILE_BYTES,
) -> list[ScannedFile]:
    """Return a bounded list of text files supplied by the caller.

    ``source`` may be a directory, a single file, a mapping of relative path
    to text, or an iterable of paths. Directory walks stay inside the resolved
    root, do not follow symlinks pointing elsewhere and skip files larger
    than ``max_bytes``. NUL-containing (binary) files are skipped. Nothing is
    written and no remote source is accepted.
    """
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValidationError("max_files must be a positive integer")
    allowed = (
        frozenset(str(item).lower() for item in extensions)
        if extensions is not None
        else None
    )

    candidates: list[tuple[str, str | None]] = []
    if isinstance(source, dict):
        for key, value in source.items():
            if not isinstance(key, (str, os.PathLike)):
                continue
            display = str(key).replace("\\", "/").lstrip("./")
            if allowed is not None and Path(display).suffix.lower() not in allowed:
                continue
            candidates.append((display, _text(value, MAX_TEXT_CHARS)))
    elif isinstance(source, (str, os.PathLike)):
        path = Path(source).expanduser()
        if path.is_dir():
            root = path.resolve()
            for child in sorted(root.rglob("*")):
                if not child.is_file() or child.is_symlink():
                    continue
                try:
                    child.resolve().relative_to(root)
                except (OSError, RuntimeError, ValueError):
                    continue
                if allowed is not None and child.suffix.lower() not in allowed:
                    continue
                candidates.append(
                    (child.relative_to(root).as_posix(), str(child))
                )
        elif path.is_file():
            candidates.append((path.name, str(path)))
        else:
            raise ValidationError("source must be an existing file or directory")
    else:
        try:
            items = list(source)
        except TypeError as exc:
            raise ValidationError("source must be a path, mapping or iterable") from exc
        for item in items:
            if isinstance(item, (str, os.PathLike)):
                if allowed is not None and Path(str(item)).suffix.lower() not in allowed:
                    continue
                candidates.append((Path(str(item)).name, str(item)))

    found: list[ScannedFile] = []
    for display, inline in candidates:
        if len(found) >= max_files:
            break
        if inline is not None:
            try:
                is_path = Path(inline).exists()
            except (OSError, ValueError):
                is_path = False
            if not is_path or "\n" in inline:
                # A dict entry: the value is the file content, not a path.
                found.append(ScannedFile(display, inline))
                continue
        try:
            file_path = Path(inline or display)
            if file_path.stat().st_size > max_bytes:
                continue
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, RuntimeError, ValueError):
            continue
        if "\x00" in text:
            continue
        found.append(ScannedFile(display, text[:MAX_TEXT_CHARS]))
    return found


def _yaml_comment(line: str) -> str:
    result: list[str] = []
    quote = ""
    escaped = False
    for char in line:
        if escaped:
            result.append(char)
            escaped = False
            continue
        if quote:
            result.append(char)
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
            result.append(char)
            continue
        if char == "#" and (not result or result[-1].isspace()):
            break
        result.append(char)
    return "".join(result).rstrip()


def _yaml_scalar(value: str) -> Any:
    item = value.strip()
    if not item:
        return ""
    if item[0] in "\"'" and item[-1] == item[0] and len(item) >= 2:
        inner = item[1:-1]
        if item[0] == '"':
            try:
                return json.loads(item)
            except ValueError:
                return inner
        return inner.replace("''", "'")
    if item[0] in "[{" and item[-1] in "]}":
        try:
            parsed = json.loads(item)
            if isinstance(parsed, (list, dict)):
                return parsed
        except ValueError:
            pass
        if item[0] == "[":
            parts = [part.strip() for part in item[1:-1].split(",") if part.strip()]
            return [_yaml_scalar(part) for part in parts]
    lower = item.lower()
    if lower in ("null", "~", ""):
        return None
    if lower in ("true", "yes", "on"):
        return True
    if lower in ("false", "no", "off"):
        return False
    if re.fullmatch(r"[+-]?\d+", item):
        try:
            return int(item)
        except ValueError:
            return item
    if re.fullmatch(r"[+-]?\d+\.\d+", item):
        try:
            return float(item)
        except ValueError:
            return item
    return item


def _yaml_lines(text: str) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    for raw in text.splitlines()[:MAX_YAML_LINES]:
        cleaned = _yaml_comment(raw)
        if not cleaned.strip() or cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent > 40:
            continue
        rows.append((indent, cleaned[indent:].strip()))
    return rows


def _yaml_mapping_entry(content: str) -> tuple[str, str] | None:
    quote = ""
    for index, char in enumerate(content):
        if char in "\"'" and (index == 0 or content[index - 1] != "\\"):
            quote = "" if quote == char else (quote or char)
        if char == ":" and not quote and (
            index + 1 == len(content) or content[index + 1] in " \t"
        ):
            return content[:index].strip().strip("\"'"), content[index + 1 :].strip()
    return None


def _yaml_block(rows: list[tuple[int, str]], start: int, indent: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 30 or start >= len(rows):
        return None, start
    sequence = rows[start][1] == "-" or rows[start][1].startswith("- ")
    if sequence:
        result: list[Any] = []
        index = start
        while index < len(rows) and rows[index][0] == indent and (
            rows[index][1] == "-" or rows[index][1].startswith("- ")
        ):
            content = rows[index][1][1:].strip()
            index += 1
            entry = _yaml_mapping_entry(content) if content else None
            if entry:
                block: list[tuple[int, str]] = [(indent + 2, content)]
                while index < len(rows) and rows[index][0] > indent:
                    block.append(rows[index])
                    index += 1
                value, _ = _yaml_block(block, 0, indent + 2, depth + 1)
                result.append(value)
            elif content:
                result.append(_yaml_scalar(content))
            else:
                value, index = _yaml_block(rows, index, indent + 2, depth + 1)
                result.append(value)
        return result, index

    result_map: dict[str, Any] = {}
    index = start
    while index < len(rows) and rows[index][0] == indent:
        content = rows[index][1]
        entry = _yaml_mapping_entry(content)
        if not entry:
            index += 1
            continue
        key, value = entry
        index += 1
        if value in ("|", "|-", ">", ">-") or value.startswith(("|", ">")):
            collected: list[str] = []
            while index < len(rows) and rows[index][0] > indent:
                collected.append(rows[index][1])
                index += 1
            separator = "\n" if value.startswith("|") else " "
            result_map[key] = separator.join(collected)
        elif value:
            result_map[key] = _yaml_scalar(value)
        else:
            child, index = _yaml_block(rows, index, indent + 2, depth + 1)
            result_map[key] = child
    return result_map, index


def _parse_simple_yaml(document: Any, label: str) -> Any:
    """Best-effort parse of a YAML subset, or pass through a Python object."""
    if not isinstance(document, str):
        return document
    rows = _yaml_lines(document)
    if not rows:
        return None
    value, _ = _yaml_block(rows, 0, rows[0][0])
    if value is None:
        raise ValidationError(f"{label} does not contain a readable YAML document")
    return value


def _findings(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    result = list(items)
    return result[:MAX_FINDINGS]


def _summary(items: Iterable[dict[str, Any]], key: str) -> dict[str, Any]:
    rows = list(items)
    return {"total": len(rows), "by_" + key: _count(row.get(key, "") for row in rows)}


# ---------------------------------------------------------------------------
# G-0726..G-0731 -- imported analyser output and declarative manifests
# ---------------------------------------------------------------------------


def import_ansible_lint(data: Any) -> dict[str, Any]:
    """Import ansible-lint JSON findings and relate rule to file and line (G-0726)."""
    rows = _as_list(data, "ansible-lint results")
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entry = _as_dict(item, f"results[{index}]")
        rule = entry.get("rule")
        if isinstance(rule, dict):
            rule_id = _text(rule.get("id") or rule.get("name"), 200)
            rule_name = _text(rule.get("short_description") or rule.get("description"), 200)
        else:
            rule_id = _text(rule or entry.get("ruleid") or entry.get("code"), 200)
            rule_name = ""
        message = _text(entry.get("message") or entry.get("msg") or rule_name)
        findings.append(
            {
                "rule_id": rule_id,
                "rule_name": rule_name,
                "file": _text(entry.get("file") or entry.get("filename") or entry.get("path"), 300),
                "line": _positive_int(entry.get("line") or entry.get("lineno")),
                "message": message,
                "severity": _text(entry.get("level") or entry.get("severity") or "warning", 40),
                "raw_ref": f"ansible-lint:results[{index}]",
            }
        )
    return {
        "tool": "ansible-lint",
        "findings": _findings(findings),
        "rules": _count(row["rule_id"] for row in findings[:MAX_FINDINGS]),
        "files": sorted({row["file"] for row in findings[:MAX_FINDINGS] if row["file"]}),
        "summary": _summary(findings[:MAX_FINDINGS], "severity"),
    }


def analyze_playbooks(source: Any, *, max_files: int = MAX_FILES) -> dict[str, Any]:
    """Read declarative Ansible playbooks without executing or contacting hosts (G-0727)."""
    files = [
        item for item in collect_files(source, extensions=(".yml", ".yaml"), max_files=max_files)
        if Path(item.path).suffix.lower() in (".yml", ".yaml") or not Path(item.path).suffix
    ]
    reports: list[dict[str, Any]] = []
    privileged: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    ShellK = frozenset({"shell", "command", "script", "raw"})

    def walk(task: Any, name: str, path: str, depth: int = 0) -> int:
        if depth > 25 or not isinstance(task, dict):
            return 0
        count = 1
        become = task.get("become") is True or (
            isinstance(task.get("become"), str)
            and task["become"].lower() in ("true", "yes")
        )
        if become or task.get("become_user"):
            privileged.append(
                {
                    "file": path,
                    "task": _text(task.get("name") or name, 200),
                    "become_user": _text(task.get("become_user"), 100),
                    "kind": "privileged_task",
                }
            )
        module = next(
            (key for key in task if key in ("get_url", "uri", "git", "shell", "command", "script", "raw")),
            "",
        )
        if module:
            body = _content_key(task.get(module))
            url_match = re.search(r"https?://[^\s\"']+", body)
            if module in ("get_url", "uri", "git") or url_match:
                downloads.append(
                    {
                        "file": path,
                        "task": _text(task.get("name") or name, 200),
                        "module": module,
                        "endpoint": redact_text(url_match.group(0))[:200] if url_match else "",
                    }
                )
        for child_key in ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks"):
            children = task.get(child_key)
            if isinstance(children, list):
                for number, child in enumerate(children, 1):
                    count += walk(child, f"{child_key}[{number}]", path, depth + 1)
        return count

    for scanned in files:
        try:
            parsed = _parse_simple_yaml(scanned.text, scanned.path)
        except ValidationError:
            continue
        plays = parsed if isinstance(parsed, list) else [parsed]
        play_count = task_count = 0
        hosts: list[str] = []
        for play in plays:
            if not isinstance(play, dict):
                continue
            play_count += 1
            host = play.get("hosts")
            if host is not None:
                hosts.append(_text(host if isinstance(host, str) else _content_key(host), 100))
            if play.get("become") is True:
                privileged.append(
                    {"file": scanned.path, "task": _text(play.get("name") or "play", 200),
                     "become_user": _text(play.get("become_user"), 100), "kind": "play"}
                )
            for collection in ("tasks", "handlers", "pre_tasks", "post_tasks", "roles"):
                tasks = play.get(collection)
                if isinstance(tasks, list):
                    for number, task in enumerate(tasks, 1):
                        task_count += walk(task, f"{collection}[{number}]", scanned.path)
        reports.append(
            {
                "file": scanned.path,
                "play_count": play_count,
                "task_count": task_count,
                "hosts": hosts,
                "executor": "none (static parse only)",
            }
        )
    return {
        "files": reports,
        "privileged": _findings(privileged),
        "downloads": _findings(downloads),
        "summary": {
            "file_count": len(reports),
            "play_count": sum(item["play_count"] for item in reports),
            "task_count": sum(item["task_count"] for item in reports),
            "privileged_count": len(privileged),
            "download_count": len(downloads),
        },
    }


K8S_SCHEMAS: dict[str, dict[str, Any]] = {
    "Pod": {"versions": ("v1",), "required": ("spec.containers",)},
    "Deployment": {"versions": ("apps/v1",), "required": ("spec.selector", "spec.template")},
    "ReplicaSet": {"versions": ("apps/v1",), "required": ("spec.selector", "spec.template")},
    "StatefulSet": {"versions": ("apps/v1",), "required": ("spec.selector", "spec.template")},
    "DaemonSet": {"versions": ("apps/v1",), "required": ("spec.selector", "spec.template")},
    "Service": {"versions": ("v1",), "required": ("spec.ports",)},
    "ConfigMap": {"versions": ("v1",), "required": ()},
    "Secret": {"versions": ("v1",), "required": ()},
    "Namespace": {"versions": ("v1",), "required": ()},
    "Job": {"versions": ("batch/v1",), "required": ("spec.template",)},
    "CronJob": {"versions": ("batch/v1",), "required": ("spec.jobTemplate", "spec.schedule")},
    "NetworkPolicy": {"versions": ("networking.k8s.io/v1",), "required": ("spec.podSelector",)},
    "Role": {"versions": ("rbac.authorization.k8s.io/v1",), "required": ("rules",)},
    "RoleBinding": {"versions": ("rbac.authorization.k8s.io/v1",), "required": ("roleRef", "subjects")},
    "Ingress": {"versions": ("networking.k8s.io/v1",), "required": ("spec.rules",)},
}


def _nested(document: Any, dotted: str) -> Any:
    value = document
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def validate_k8s_manifest(document: Any, *, strict: bool = False) -> dict[str, Any]:
    """Validate Kubernetes manifests against a local table keyed by declared apiVersion (G-0728)."""
    docs = document if isinstance(document, list) else [document]
    reports: list[dict[str, Any]] = []
    for index, item in enumerate(docs):
        obj = _as_dict(item, f"manifest[{index}]")
        api = _text(obj.get("apiVersion"), 100)
        kind = _text(obj.get("kind"), 100)
        metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        name = _text(metadata.get("name"), 200)
        errors: list[str] = []
        warnings: list[str] = []
        schema = K8S_SCHEMAS.get(kind)
        if not api:
            errors.append("missing apiVersion")
        if not kind:
            errors.append("missing kind")
        if schema is None and kind:
            warnings.append(f"no local schema for kind {kind!r}")
        if schema and api and api not in schema["versions"]:
            errors.append(
                f"apiVersion {api!r} unsupported for {kind}; expected {', '.join(schema['versions'])}"
            )
        if not name:
            errors.append("missing metadata.name")
        for required in (schema or {}).get("required", ()):
            value = _nested(obj, required)
            if value is None or value == [] or value == {}:
                errors.append(f"missing {required}")
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        if isinstance(_nested(obj, "spec.selector"), dict):
            selector = _nested(obj, "spec.selector")
            labels = _nested(obj, "spec.template.metadata.labels")
            if isinstance(labels, dict) and isinstance(selector.get("matchLabels"), dict):
                if labels != selector["matchLabels"]:
                    errors.append("spec.selector.matchLabels does not match template labels")
        containers = _nested(obj, "spec.template.spec.containers")
        if containers is None:
            containers = spec.get("containers")
        if isinstance(containers, list):
            for number, container in enumerate(containers):
                if not isinstance(container, dict):
                    continue
                image = _text(container.get("image"), 200)
                if not image:
                    errors.append(f"container[{number}] has no image")
                elif image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
                    warnings.append(f"container[{number}] uses an unpinned image {image!r}")
                security = container.get("securityContext")
                if isinstance(security, dict) and (
                    security.get("privileged") is True
                    or security.get("allowPrivilegeEscalation") is True
                ):
                    warnings.append(f"container[{number}] requests extra privileges")
        if kind == "Secret" and not (obj.get("data") or obj.get("stringData")):
            warnings.append("Secret has no data/stringData")
        if strict:
            errors.extend(warnings)
            warnings = []
        reports.append(
            {
                "index": index,
                "api_version": api,
                "kind": kind,
                "namespace": _text(metadata.get("namespace"), 200),
                "name": name,
                "valid": not errors,
                "errors": errors,
                "warnings": warnings,
            }
        )
    return {
        "manifests": reports,
        "summary": {
            "total": len(reports),
            "valid": sum(1 for row in reports if row["valid"]),
            "invalid": sum(1 for row in reports if not row["valid"]),
        },
    }


def compare_helm_releases(release_a: Any, release_b: Any) -> dict[str, Any]:
    """Compare rendered Helm manifests supplied for two releases (G-0729)."""
    def index_release(release: Any, label: str) -> dict[str, dict[str, Any]]:
        container = _as_dict(release, f"release {label}")
        docs = container.get("manifests")
        if docs is None:
            docs = [{"release": label, "manifests": container}]
        if not isinstance(docs, list):
            raise ValidationError(f"release {label} manifests must be a list")
        indexed: dict[str, dict[str, Any]] = {}
        for number, doc in enumerate(docs):
            item = _as_dict(doc, f"release {label} manifest[{number}]")
            metadata = item.get("metadata")
            metadata = metadata if isinstance(metadata, dict) else {}
            name = _text(item.get("name") or metadata.get("name"), 200)
            namespace = _text(item.get("namespace") or metadata.get("namespace"), 200)
            identity = "/".join(
                (_text(item.get("apiVersion"), 200),
                 _text(item.get("kind"), 200),
                 namespace,
                 name)
            )
            identity = identity.strip("/") or f"anonymous[{number}]"
            indexed[identity] = {
                "release": label,
                "api_version": _text(item.get("apiVersion"), 100),
                "kind": _text(item.get("kind"), 100),
                "namespace": namespace,
                "name": name,
                "sha256": _digest(_content_key(item)),
            }
        return indexed

    left = index_release(release_a, "a")
    right = index_release(release_b, "b")
    added = [{**right[key], "identity": key} for key in sorted(right.keys() - left.keys())]
    removed = [{**left[key], "identity": key} for key in sorted(left.keys() - right.keys())]
    changed = [
        {
            **right[key],
            "identity": key,
            "previous_sha256": left[key]["sha256"],
        }
        for key in sorted(left.keys() & right.keys())
        if left[key]["sha256"] != right[key]["sha256"]
    ]
    unchanged = [
        key for key in sorted(left.keys() & right.keys())
        if left[key]["sha256"] == right[key]["sha256"]
    ]
    return {
        "added": added[:MAX_FINDINGS],
        "removed": removed[:MAX_FINDINGS],
        "changed": changed[:MAX_FINDINGS],
        "unchanged": unchanged[:MAX_FINDINGS],
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged),
        },
    }


def analyze_rego(text: Any) -> dict[str, Any]:
    """Statically inspect a Rego policy: no evaluation and no OPA process (G-0730)."""
    source = _text(text, MAX_TEXT_CHARS)
    package_match = re.search(r"^\s*package\s+([\w.]+)", source, re.MULTILINE)
    imports = re.findall(r"^\s*import\s+([\w.]+)", source, re.MULTILINE)
    rules: list[dict[str, Any]] = []
    warnings: list[str] = []
    depth = 0
    for line_number, raw in enumerate(source.splitlines(), 1):
        code = raw.split("#", 1)[0].strip()
        if depth == 0:
            match = re.match(r"^([a-zA-Z_][\w]*)\s*(?:\{|\(=|=)", code)
            if match and match.group(1) not in ("package", "import", "else", "default"):
                rules.append(
                    {
                        "name": match.group(1),
                        "line": line_number,
                        "kind": "permissive" if match.group(1) == "allow" else "rule",
                        "head": _text(code, 200),
                        "body_lines": 0,
                    }
                )
        depth = max(0, depth + code.count("{") - code.count("}"))
    if package_match is None:
        warnings.append("missing package declaration")
    if not rules:
        warnings.append("no rules found")
    if re.search(r"(?i)\bdefault\s+allow\s*=\s*true\b", source):
        warnings.append("default allow = true is permissive")
    for match in re.finditer(r"^\s*allow\s*(?:\{|\=)\s*true\s*\}?\s*$", source, re.MULTILINE):
        warnings.append(
            f"unconditional allow rule at line {source.count(chr(10), 0, match.start()) + 1}"
        )
    for index, rule in enumerate(rules):
        follow = source.splitlines()[rule["line"]:]
        body = 0
        for line in follow:
            if "{" in rule["head"] and line.strip() == "}":
                body += 1
                break
            if line.strip() and not line.strip().startswith("#"):
                body += 1
        rules[index]["body_lines"] = body
    return {
        "package": package_match.group(1) if package_match else "",
        "imports": imports[:100],
        "rules": rules[:MAX_FINDINGS],
        "input_references": sorted(
            "input." + ref
            for ref in set(re.findall(r"\binput\.([\w.\[\]\"'-]+)", source))
        )[:100],
        "data_references": sorted(set(re.findall(r"\bdata\.([\w.]+)", source)))[:100],
        "with_input": len(re.findall(r"\bwith\s+input\s+as\b", source)),
        "warnings": warnings,
        "summary": {"rule_count": len(rules), "warning_count": len(warnings)},
    }


def import_conftest(data: Any) -> dict[str, Any]:
    """Import Conftest JSON output and relate violations to source files (G-0731)."""
    rows = _as_list(data, "conftest results")
    findings: list[dict[str, Any]] = []
    successes = 0
    categories = ("failures", "warnings", "exceptions")
    for index, item in enumerate(rows):
        entry = _as_dict(item, f"results[{index}]")
        filename = _text(entry.get("filename") or entry.get("file"), 300)
        namespace = _text(entry.get("namespace"), 200)
        successes += len(entry.get("successes") or []) if isinstance(entry.get("successes"), list) else 0
        for category in categories:
            violations = entry.get(category)
            if not isinstance(violations, list):
                continue
            for number, violation in enumerate(violations):
                if isinstance(violation, dict):
                    rule = _text(violation.get("line") or violation.get("rule"), 200)
                    message = _text(violation.get("msg") or violation.get("message"), 300)
                else:
                    rule, message = _text(violation, 200), ""
                findings.append(
                    {
                        "file": filename,
                        "namespace": namespace,
                        "category": category,
                        "rule_id": rule,
                        "message": message,
                        "raw_ref": f"conftest:results[{index}].{category}[{number}]",
                    }
                )
    return {
        "tool": "conftest",
        "findings": _findings(findings),
        "success_count": successes,
        "files": sorted({row["file"] for row in findings[:MAX_FINDINGS] if row["file"]}),
        "summary": _summary(findings[:MAX_FINDINGS], "category"),
    }


# ---------------------------------------------------------------------------
# G-0732..G-0737 -- Docker, Compose and cross-environment inventory
# ---------------------------------------------------------------------------


def _dockerfile_instructions(text: str) -> list[dict[str, Any]]:
    instructions: list[dict[str, Any]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(_text(text, MAX_TEXT_CHARS).splitlines(), 1):
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        if not pending:
            start = number
        pending = (pending + " " + line).strip() if pending else line
        if pending.endswith("\\"):
            pending = pending[:-1].rstrip()
            continue
        match = _INSTRUCTION.match(pending)
        if match:
            instructions.append(
                {
                    "keyword": match.group(1).upper(),
                    "arguments": redact_text(match.group(2).strip()),
                    "line": start,
                }
            )
        pending = ""
    return instructions


def analyze_dockerfile_policies(text: Any) -> dict[str, Any]:
    """Inspect declarative Dockerfile security policy choices (G-0732)."""
    instructions = _dockerfile_instructions(_text(text, MAX_TEXT_CHARS))
    findings: list[dict[str, Any]] = []
    base_images: list[dict[str, Any]] = []
    has_healthcheck = False
    used_shell = False

    def add(line: int, kind: str, message: str, severity: str = "warning") -> None:
        findings.append({"line": line, "kind": kind, "message": message, "severity": severity})

    for item in instructions:
        keyword, arguments, line = item["keyword"], item["arguments"], item["line"]
        if keyword == "FROM":
            parts = arguments.split()
            image = parts[0] if parts else ""
            tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
            pinned = "@sha256:" in image or bool(tag) and tag not in (
                "latest", "dev", "main", "master", "stable"
            )
            base_images.append({"image": image, "line": line, "pinned": pinned})
            if not pinned and image != "scratch":
                add(line, "unpinned_base", f"base image {image!r} has no fixed version")
        elif keyword == "ADD" and re.search(r"(?i)^https?://", arguments):
            add(line, "remote_add", "ADD from a URL is less auditable than COPY; fetch with a pinned checksum")
        elif keyword == "HEALTHCHECK":
            has_healthcheck = True
        elif keyword in ("RUN", "CMD", "ENTRYPOINT") and re.search(
            r"(?i)(curl|wget)[^\n|]*\|\s*(ba)?sh", arguments
        ):
            used_shell = True
            add(line, "pipe_to_shell", "downloaded content is piped to a shell", "high")
        elif keyword == "RUN" and re.search(r"(?i)\b(?:apt-get|apk|yum)\s+upgrade\b", arguments):
            add(line, "upgrade_in_layer", "package upgrade makes builds non-reproducible")
        elif keyword in ("ENV", "ARG") and re.search(
            r"(?i)\b(?:password|secret|token|api[_-]?key)\b\s*=", arguments
        ):
            add(line, "declared_secret", "credential-looking value declared in the build file", "high")
        elif keyword == "COPY" and arguments.strip() in (". .", "./ ./"):
            add(line, "broad_copy", "COPY . . includes the whole build context")
    if not has_healthcheck:
        findings.append(
            {"line": 0, "kind": "missing_healthcheck", "message": "no HEALTHCHECK declared", "severity": "info"}
        )
    return {
        "instructions": instructions[:MAX_FINDINGS],
        "base_images": base_images[:MAX_FINDINGS],
        "policy_findings": _findings(findings),
        "summary": {
            "instruction_count": len(instructions),
            "finding_count": len(findings),
            "uses_pipe_to_shell": used_shell,
        },
    }


def _wide_chmod_mode(arguments: str) -> bool:
    """True only for chmod modes granting group/other write or special bits (G-0733)."""
    match = re.search(r"(?i)\bchmod\s+(?:-\w+\s+)*(\S+)", arguments)
    if not match:
        return False
    mode = match.group(1)
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return bool(int(mode, 8) & 0o7022)
    return bool(re.search(r"[ago]{1,3}\+w", mode))


def detect_dockerfile_privilege(text: Any) -> dict[str, Any]:
    """Detect Dockerfile instructions that change user, capabilities or permissions (G-0733)."""
    instructions = _dockerfile_instructions(_text(text, MAX_TEXT_CHARS))
    findings: list[dict[str, Any]] = []
    users: list[str] = []
    for item in instructions:
        keyword, arguments, line = item["keyword"], item["arguments"], item["line"]
        if keyword == "USER":
            users.append(arguments)
            if arguments.split()[:1] in (["root"], ["0"]):
                findings.append(
                    {"line": line, "instruction": "USER " + arguments, "kind": "root_user",
                     "severity": "high", "recommendation": "use a dedicated unprivileged user"}
                )
        if "--privileged" in arguments:
            findings.append(
                {"line": line, "instruction": keyword + " " + arguments, "kind": "privileged",
                 "severity": "high", "recommendation": "avoid privileged execution"}
            )
        for flag in ("--cap-add", "--security-opt"):
            for match in re.finditer(re.escape(flag) + r"\s+(\S+)", arguments):
                findings.append(
                    {"line": line, "instruction": keyword + " " + arguments, "kind": flag[2:],
                     "severity": "warning" if flag == "--cap-add" else "info",
                     "detail": _text(match.group(1), 100),
                     "recommendation": "drop unnecessary capabilities and document exceptions"}
                )
        if _wide_chmod_mode(arguments):
            findings.append(
                {"line": line, "instruction": keyword + " " + arguments, "kind": "wide_permissions",
                 "severity": "high", "recommendation": "restrict mode and ownership"}
            )
        if re.search(r"(?i)\bchown\s+root\b", arguments):
            findings.append(
                {"line": line, "instruction": keyword + " " + arguments, "kind": "root_ownership",
                 "severity": "warning", "recommendation": "avoid root-owned application files"}
            )
    if not users:
        findings.append(
            {"line": 0, "instruction": "", "kind": "implicit_root", "severity": "warning",
             "recommendation": "declare an unprivileged USER"}
        )
    return {
        "users": users[:100],
        "findings": _findings(findings),
        "summary": _summary(findings[:MAX_FINDINGS], "kind"),
    }


BLOCKING_HADOLINT_CODES = frozenset(
    {"DL3002", "DL3003", "DL3006", "DL3013", "DL3015", "DL3016", "DL3018",
     "DL3020", "DL3025", "DL4006", "DL4047"}
)


def import_hadolint(data: Any) -> dict[str, Any]:
    """Import Hadolint JSON and split blocking failures from recommendations (G-0734)."""
    rows = _as_list(data, "hadolint results")
    blocking: list[dict[str, Any]] = []
    recommendations: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entry = _as_dict(item, f"results[{index}]")
        code = _text(entry.get("code"), 40)
        level = _text(entry.get("level") or entry.get("severity"), 40).lower()
        finding = {
            "code": code,
            "file": _text(entry.get("file"), 300),
            "line": _positive_int(entry.get("line")),
            "message": _text(entry.get("message"), 300),
            "level": level or "warning",
            "raw_ref": f"hadolint:results[{index}]",
        }
        if level == "error" or code in BLOCKING_HADOLINT_CODES:
            blocking.append(finding)
        else:
            recommendations.append(finding)
    return {
        "tool": "hadolint",
        "blocking": _findings(blocking),
        "recommendations": _findings(recommendations),
        "by_code": _count([row["code"] for row in (blocking + recommendations)[:MAX_FINDINGS]]),
        "summary": {
            "blocking_count": len(blocking),
            "recommendation_count": len(recommendations),
        },
    }


def _is_loopback_bind(host_ip: Any) -> bool:
    """True for bind addresses reachable only from the local host."""
    host = _text(host_ip, 100).strip().strip("[]").lower()
    if not host:
        return False
    if host in ("localhost", "::1", "ip6-localhost", "ip6-loopback",
                "0:0:0:0:0:0:0:1"):
        return True
    return host.startswith("127.")


def analyze_compose_exposure(document: Any) -> dict[str, Any]:
    """Analyse Compose services for published ports and declared volumes (G-0735)."""
    parsed = _parse_simple_yaml(document, "compose document")
    data = _as_dict(parsed, "compose document")
    services = data.get("services")
    if not isinstance(services, dict):
        raise ValidationError("compose document must define a 'services' mapping")
    published: list[dict[str, Any]] = []
    host_volumes: list[dict[str, Any]] = []
    service_rows: list[dict[str, Any]] = []
    for name, raw in services.items():
        service = _as_dict(raw, f"services[{name}]")
        ports = service.get("ports") or []
        volumes = service.get("volumes") or []
        if not isinstance(ports, list):
            ports = [ports]
        if not isinstance(volumes, list):
            volumes = [volumes]
        for number, port in enumerate(ports):
            if isinstance(port, dict):
                target = _port_text(port.get("target"))
                host = _port_text(port.get("published"))
                host_ip = _text(port.get("host_ip"), 100)
                protocol = _text(port.get("protocol") or "tcp", 20)
            elif isinstance(port, (str, int)):
                parts = str(port).split(":")
                if len(parts) >= 2 and parts[-2].isdigit():
                    host, target = parts[-2], parts[-1].split("/")[0]
                else:
                    host, target = None, parts[-1].split("/")[0]
                host_ip = parts[0] if len(parts) >= 3 and parts[0] else ""
                protocol = "udp" if "/udp" in str(port) else "tcp"
            else:
                continue
            published.append(
                {
                    "service": _text(name, 200),
                    "container_port": _text(target, 100),
                    "host_port": _text(host, 100),
                    "host_ip": host_ip,
                    "protocol": protocol,
                    "public": bool(host) and not _is_loopback_bind(host_ip),
                    "index": number,
                }
            )
        for number, volume in enumerate(volumes):
            if isinstance(volume, dict):
                source = _text(volume.get("source"), 300)
                target = _text(volume.get("target"), 300)
                mode = _text(volume.get("read_only") and "ro" or "rw", 10)
            elif isinstance(volume, str):
                parts = volume.split(":")
                source = parts[0] if len(parts) > 1 else ""
                target = parts[1] if len(parts) > 1 else parts[0]
                mode = parts[2] if len(parts) > 2 else "rw"
            else:
                continue
            host_mount = bool(source) and (
                source.startswith(("/", ".", "~")) or re.match(r"^[A-Za-z]:[\\/]", source)
            )
            if host_mount:
                host_volumes.append(
                    {
                        "service": _text(name, 200),
                        "source": source,
                        "target": target,
                        "mode": mode,
                        "writable": mode != "ro",
                        "index": number,
                    }
                )
        service_rows.append(
            {
                "name": _text(name, 200),
                "image": _text(service.get("image"), 200),
                "published_port_count": sum(1 for row in published if row["service"] == name),
                "host_volume_count": sum(1 for row in host_volumes if row["service"] == name),
                "privileged": service.get("privileged") is True,
            }
        )
    return {
        "services": service_rows[:MAX_FINDINGS],
        "published_ports": published[:MAX_FINDINGS],
        "host_volumes": host_volumes[:MAX_FINDINGS],
        "summary": {
            "service_count": len(service_rows),
            "published_port_count": len(published),
            "host_volume_count": len(host_volumes),
            "writable_host_volume_count": sum(1 for row in host_volumes if row["writable"]),
        },
    }
analyze_compose = analyze_compose_exposure  # W8-FIX-01: compat alias for the pre-disambiguation name


def _environment_of(path: str) -> str:
    parts = [part.lower() for part in re.split(r"[\\/]", path) if part]
    for part in parts:
        if part in _ENVIRONMENTS:
            return part
    return "default"


def inventory_iac_dependencies(source: Any, *, max_files: int = MAX_FILES) -> dict[str, Any]:
    """Inventory Terraform modules and Ansible roles/collections per environment (G-0736)."""
    files = collect_files(source, extensions=(".tf", ".yml", ".yaml"), max_files=max_files)
    dependencies: list[dict[str, Any]] = []
    for scanned in files:
        lines = scanned.text.splitlines()
        environment = _environment_of(scanned.path)
        # Terraform module blocks: module "name" { source = "..."; version = "..." }
        for index, line in enumerate(lines, 1):
            match = re.search(r"\bmodule\s+\"([^\"]+)\"\s*\{", line)
            if not match:
                continue
            depth = 1
            body: list[str] = []
            for following in lines[index:]:
                body.append(following)
                depth += following.count("{") - following.count("}")
                if depth <= 0:
                    break
            joined = "\n".join(body)
            source_match = re.search(r"(?m)^\s*source\s*=\s*[\"']([^\"']+)[\"']", joined)
            version_match = re.search(r"(?m)^\s*version\s*=\s*[\"']([^\"']+)[\"']", joined)
            dependencies.append(
                {
                    "kind": "terraform_module",
                    "environment": environment,
                    "name": match.group(1),
                    "source": _text(source_match.group(1) if source_match else "", 300),
                    "version": _text(version_match.group(1) if version_match else "", 100),
                    "file": scanned.path,
                    "line": index,
                }
            )
        # Ansible requirements: collections/roles entries, dict or "name,version" strings.
        try:
            parsed = _parse_simple_yaml(scanned.text, scanned.path)
        except ValidationError:
            parsed = None
        if isinstance(parsed, dict):
            for section in ("collections", "roles"):
                entries = parsed.get(section)
                if not isinstance(entries, list):
                    continue
                for number, entry in enumerate(entries, 1):
                    if isinstance(entry, dict):
                        name = _text(entry.get("name"), 200)
                        version = _text(entry.get("version"), 100)
                        origin = _text(entry.get("source"), 300)
                    else:
                        pieces = [_text(piece, 200).strip() for piece in str(entry).split(",")]
                        name, version = pieces[0], pieces[1] if len(pieces) > 1 else ""
                        origin = ""
                    dependencies.append(
                        {
                            "kind": "ansible_" + section[:-1] if section == "roles" else "ansible_collection",
                            "environment": environment,
                            "name": name,
                            "source": origin,
                            "version": version,
                            "file": scanned.path,
                            "line": number,
                        }
                    )
    conflicts: list[dict[str, Any]] = {}
    for row in dependencies:
        key = (row["kind"], row["name"], row["source"])
        conflicts.setdefault(key, {}).setdefault(row["version"] or "unpinned", []).append(
            row["environment"]
        )
    version_conflicts = [
        {
            "kind": key[0],
            "name": key[1],
            "source": key[2],
            "versions": {
                version: sorted(set(environments))
                for version, environments in versions.items()
            },
        }
        for key, versions in conflicts.items()
        if len(versions) > 1
    ]
    return {
        "dependencies": dependencies[:MAX_FINDINGS],
        "environments": sorted({row["environment"] for row in dependencies}),
        "version_conflicts": version_conflicts[:MAX_FINDINGS],
        "summary": {
            "dependency_count": len(dependencies),
            "terraform_module_count": sum(1 for row in dependencies if row["kind"] == "terraform_module"),
            "ansible_count": sum(1 for row in dependencies if row["kind"].startswith("ansible_")),
            "conflict_count": len(version_conflicts),
        },
    }


def iac_drift_map(
    source_a: Any, source_b: Any, *, max_files: int = MAX_FILES
) -> dict[str, Any]:
    """Map drift between two locally supplied IaC trees, without any remote access (G-0737)."""
    def snapshots(source: Any) -> dict[str, str]:
        result: dict[str, str] = {}
        for item in collect_files(source, max_files=max_files):
            result[item.path] = _digest(item.text)
        return result

    left, right = snapshots(source_a), snapshots(source_b)
    added = [
        {"path": path, "sha256": right[path], "change": "added"}
        for path in sorted(right.keys() - left.keys())
    ]
    removed = [
        {"path": path, "sha256": left[path], "change": "removed"}
        for path in sorted(left.keys() - right.keys())
    ]
    modified = [
        {"path": path, "previous_sha256": left[path], "current_sha256": right[path],
         "change": "modified"}
        for path in sorted(left.keys() & right.keys())
        if left[path] != right[path]
    ]
    return {
        "added": added[:MAX_FINDINGS],
        "removed": removed[:MAX_FINDINGS],
        "modified": modified[:MAX_FINDINGS],
        "unchanged_count": len(left.keys() & right.keys()) - len(modified),
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "modified": len(modified),
            "source_a_files": len(left),
            "source_b_files": len(right),
        },
    }


# ---------------------------------------------------------------------------
# G-0738..G-0741 -- secret discovery and imported secret reports
# ---------------------------------------------------------------------------


def scan_secrets(
    source: Any, *, max_files: int = MAX_FILES, extensions: Iterable[str] | None = None
) -> dict[str, Any]:
    """Find secrets by local patterns and mask every value before reporting (G-0738/G-0739)."""
    files = collect_files(
        source,
        extensions=_CODE_EXTENSIONS if extensions is None else extensions,
        max_files=max_files,
    )
    findings: list[dict[str, Any]] = []
    for scanned in files:
        for number, line in enumerate(scanned.text.splitlines(), 1):
            if not line.strip() or len(line) > MAX_TEXT_CHARS:
                continue
            for name, pattern in _SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    group = 1 if name in _SECRET_GROUP else 0
                    value = match.group(group) or match.group(0)
                    masked = mask_secret(value)
                    findings.append(
                        {
                            "file": scanned.path,
                            "line": number,
                            "column": match.start() + 1,
                            "pattern": name,
                            "masked": masked,
                            "fingerprint": _digest(value),
                            "evidence": redact_text(line)[:MAX_LINE_CHARS],
                        }
                    )
                    if len(findings) >= MAX_FINDINGS:
                        break
                if len(findings) >= MAX_FINDINGS:
                    break
            if len(findings) >= MAX_FINDINGS:
                break
    return {
        "findings": findings,
        "summary": _summary(findings, "pattern"),
        "redaction": REDACTED,
    }


def export_secret_findings(report: Any) -> dict[str, Any]:
    """Export only safe fields: raw secret values are never included (G-0739)."""
    findings = report.get("findings", []) if isinstance(report, dict) else _as_list(report, "report")
    allowed = ("file", "line", "column", "pattern", "masked", "fingerprint",
               "rule_id", "commit", "first_commit", "category", "status")
    exported: list[dict[str, Any]] = []
    for item in findings[:MAX_FINDINGS]:
        entry = _as_dict(item, "finding")
        row = {key: entry[key] for key in allowed if key in entry}
        row["masked"] = mask_secret(row.get("masked"))
        exported.append(row)
    return {
        "findings": exported,
        "count": len(exported),
        "redaction": REDACTED,
        "note": "raw secret values are never exported",
    }


def import_secret_reports(data: Any, *, tool: str | None = None) -> dict[str, Any]:
    """Import Gitleaks or TruffleHog JSON without executing either tool (G-0740)."""
    rows = _as_list(data, "secret report")
    detected = tool
    if detected is None and rows:
        first = rows[0] if isinstance(rows[0], dict) else {}
        if "DetectorName" in first or "Raw" in first or "SourceMetadata" in first:
            detected = "trufflehog"
        elif "RuleID" in first or "Fingerprint" in first or "Secret" in first:
            detected = "gitleaks"
    detected = (detected or "unknown").lower()
    if detected not in ("gitleaks", "trufflehog", "unknown"):
        raise ValidationError("tool must be 'gitleaks', 'trufflehog' or None")
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entry = _as_dict(item, f"findings[{index}]")
        if detected == "trufflehog" or "DetectorName" in entry:
            metadata = entry.get("SourceMetadata")
            location = {}
            if isinstance(metadata, dict):
                data_section = metadata.get("Data")
                if isinstance(data_section, dict):
                    for values in data_section.values():
                        if isinstance(values, dict):
                            location = values
                            break
            value = entry.get("Raw") or entry.get("Redacted") or ""
            rule = _text(entry.get("DetectorName"), 200)
            file = _text(location.get("file") or entry.get("file"), 300)
            line = _positive_int(location.get("line") or entry.get("line"))
            verified = entry.get("Verified") is True
        else:
            value = entry.get("Secret") or ""
            rule = _text(entry.get("RuleID") or entry.get("rule"), 200)
            file = _text(entry.get("File") or entry.get("file"), 300)
            line = _positive_int(entry.get("StartLine") or entry.get("line"))
            verified = False
        findings.append(
            {
                "tool": detected,
                "rule_id": rule,
                "file": file,
                "line": line,
                "masked": mask_secret(value),
                "fingerprint": _text(entry.get("Fingerprint"), 200) or _digest(str(value)),
                "commit": _text(entry.get("Commit") or entry.get("commit"), 100),
                "verified": verified,
                "description": _text(entry.get("Description") or entry.get("description"), 300),
                "raw_ref": f"{detected}:findings[{index}]",
            }
        )
    return {
        "tool": detected,
        "findings": _findings(findings),
        "summary": {
            "total": len(findings),
            "verified": sum(1 for row in findings if row["verified"]),
        },
        "executed_tools": False,
    }


def _secret_key(finding: dict[str, Any]) -> str:
    return "|".join(
        (
            finding.get("rule_id", ""),
            finding.get("file", ""),
            finding.get("fingerprint") or finding.get("masked", ""),
        )
    )


def _normalise_secret_input(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict) and "findings" in data:
        data = data["findings"]
    rows = _as_list(data, "secret findings")
    result: list[dict[str, Any]] = []
    for index, item in enumerate(rows):
        entry = _as_dict(item, f"findings[{index}]")
        result.append(
            {
                "rule_id": _text(entry.get("rule_id") or entry.get("RuleID"), 200),
                "file": _text(entry.get("file") or entry.get("File"), 300),
                "line": _positive_int(entry.get("line") or entry.get("StartLine")),
                "masked": mask_secret(entry.get("masked") or entry.get("Secret") or entry.get("Raw")),
                "fingerprint": _text(entry.get("fingerprint") or entry.get("Fingerprint"), 200),
                "commit": _text(entry.get("commit") or entry.get("Commit"), 100),
            }
        )
    return result


def compare_secret_findings(
    baseline: Any, current: Any, *, first_commit: str | None = None
) -> dict[str, Any]:
    """Compare secret findings between supplied commits and report the first seen commit (G-0741)."""
    before = {_secret_key(row): row for row in _normalise_secret_input(baseline)}
    after = {_secret_key(row): row for row in _normalise_secret_input(current)}
    fallback = _text(first_commit, 100)
    first_seen: dict[str, str] = {}
    new: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []
    for key, row in after.items():
        commit = row["commit"] or before.get(key, {}).get("commit") or fallback or "unknown"
        first_seen[key] = commit
        item = {**row, "first_commit": commit}
        if key in before:
            item["status"] = "persistent"
            persistent.append(item)
        else:
            item["status"] = "new"
            new.append(item)
    resolved = [
        {**row, "status": "resolved", "first_commit": row["commit"] or fallback or "unknown"}
        for key, row in before.items()
        if key not in after
    ]
    return {
        "new": _findings(new),
        "persistent": _findings(persistent),
        "resolved": _findings(resolved),
        "first_seen": first_seen,
        "summary": {
            "new": len(new), "persistent": len(persistent), "resolved": len(resolved)
        },
    }


# ---------------------------------------------------------------------------
# G-0742..G-0747 -- configuration, pipelines and licences
# ---------------------------------------------------------------------------


def detect_external_endpoints(
    source: Any, *, max_files: int = MAX_FILES
) -> dict[str, Any]:
    """List external endpoints declared in versioned configuration files (G-0742)."""
    files = collect_files(source, extensions=_CONFIG_EXTENSIONS, max_files=max_files)
    findings: list[dict[str, Any]] = []
    local_suffixes = (".local", ".internal", ".localhost")
    for scanned in files:
        for number, line in enumerate(scanned.text.splitlines(), 1):
            for match in _URL.finditer(line):
                raw = match.group(0).rstrip(".,);")
                try:
                    split = urlsplit(raw)
                except ValueError:
                    continue
                try:
                    port = split.port
                except ValueError:
                    # urlsplit does not validate the port; accessing .port does.
                    # Keep the declared endpoint but do not let a malformed or
                    # out-of-range port abort the whole scan (G-0742).
                    port = None
                host = split.hostname or ""
                local = (
                    host in ("localhost", "127.0.0.1", "::1")
                    or host.endswith(local_suffixes)
                    or host.startswith(("10.", "192.168."))
                    or bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", host))
                )
                findings.append(
                    {
                        "file": scanned.path,
                        "line": number,
                        "scheme": split.scheme.lower(),
                        "host": _text(host, 200),
                        "port": port,
                        "url": redact_text(raw)[:300],
                        "local": local,
                        "external": not local,
                    }
                )
                if len(findings) >= MAX_FINDINGS:
                    break
            if len(findings) >= MAX_FINDINGS:
                break
    return {
        "endpoints": findings,
        "external_count": sum(1 for row in findings if row["external"]),
        "summary": _summary([{"kind": "external" if row["external"] else "local"} for row in findings], "kind"),
    }


_HEADER_PATTERNS = (
    ("cors", re.compile(r"(?i)(Access-Control-Allow-(?:Origin|Methods|Headers)|allowed[_-]origins|cors)")),
    ("csp", re.compile(r"(?i)(Content-Security-Policy|default-src|script-src|object-src)")),
    ("hsts", re.compile(r"(?i)(Strict-Transport-Security|max-age\s*=\s*\d{4,})")),
    ("x_frame_options", re.compile(r"(?i)X-Frame-Options")),
    ("content_type_options", re.compile(r"(?i)X-Content-Type-Options")),
    ("referrer_policy", re.compile(r"(?i)Referrer-Policy")),
    ("permissions_policy", re.compile(r"(?i)Permissions-Policy")),
)


def list_header_policies(source: Any, *, max_files: int = MAX_FILES) -> dict[str, Any]:
    """List CORS/CSP and other security headers expressed as versioned config (G-0743)."""
    files = collect_files(source, extensions=_CONFIG_EXTENSIONS, max_files=max_files)
    findings: list[dict[str, Any]] = []
    for scanned in files:
        for number, line in enumerate(scanned.text.splitlines(), 1):
            for policy, pattern in _HEADER_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                findings.append(
                    {
                        "policy": policy,
                        "token": _text(match.group(0), 100),
                        "file": scanned.path,
                        "line": number,
                        "value": redact_text(line)[:MAX_LINE_CHARS],
                    }
                )
                break  # one finding per line/policy token
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in findings:
        grouped.setdefault(row["policy"], []).append(row)
    return {
        "policies": {key: rows[:MAX_FINDINGS] for key, rows in sorted(grouped.items())},
        "findings": _findings(findings),
        "summary": _summary(findings[:MAX_FINDINGS], "policy"),
    }


_HIGH_TOKEN_SCOPES = frozenset({"contents", "id-token", "packages", "actions", "security-events"})


def analyze_ci_workflow(document: Any) -> dict[str, Any]:
    """Inspect declared CI workflow permissions, token scopes and action pins (G-0744)."""
    parsed = _parse_simple_yaml(document, "workflow")
    data = _as_dict(parsed, "workflow")
    findings: list[dict[str, Any]] = []
    permissions: dict[str, Any] = {}

    def add(kind: str, detail: str, severity: str = "warning", where: str = "") -> None:
        findings.append({"kind": kind, "detail": detail[:200], "severity": severity, "location": where})

    def collect_permissions(node: Any, where: str, jobs: dict[str, Any]) -> None:
        if node is None:
            return
        if isinstance(node, str):
            if node in ("write-all", "read-all"):
                add("broad_permissions", node, "high" if node == "write-all" else "info", where)
            return
        if not isinstance(node, dict):
            return
        for scope, value in node.items():
            permissions[str(scope)] = value
            if value in ("write", "all") and str(scope) in _HIGH_TOKEN_SCOPES:
                add("write_scope", f"{scope}: {value}", "high", where)

    collect_permissions(data.get("permissions"), "workflow", {})
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        jobs = {}
    for name, raw in jobs.items():
        if isinstance(raw, dict):
            collect_permissions(raw.get("permissions"), f"jobs.{name}", jobs)
    if "permissions" not in data:
        add("implicit_token", "no permissions block: the default token scope applies", "warning", "workflow")
    events = data.get("on", data.get(True))
    if isinstance(events, dict):
        for trigger in ("pull_request_target", "workflow_run"):
            if trigger in events:
                add("privileged_trigger", trigger, "high", "on")
    raw_text = document if isinstance(document, str) else _content_key(data)
    for match in re.finditer(r"(?m)^\s*(?:-\s*)?(?:uses|image):\s*(.+)$", raw_text):
        reference = _text(match.group(1), 200)
        if reference.startswith(("docker://", "./")):
            continue
        if "@" not in reference or not re.search(r"@[0-9a-f]{40}$", reference):
            add("unpinned_action", reference, "warning", "steps")
    if re.search(r"(?i)secrets\.[A-Z_]+", raw_text):
        add("secret_usage", "workflow references repository secrets", "info", "steps")
    return {
        "permissions": permissions,
        "jobs": sorted(str(name) for name in jobs),
        "findings": _findings(findings),
        "summary": _summary(findings[:MAX_FINDINGS], "kind"),
    }


def detect_unpinned_downloads(text: Any, *, filename: str = "") -> dict[str, Any]:
    """Find build-script binary downloads without a fixed checksum (G-0745)."""
    source = _text(text, MAX_TEXT_CHARS)
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []
    command = re.compile(r"(?i)\b(curl|wget|iwr|invoke-webrequest)\b")
    checksum = re.compile(
        r"(?i)(sha256|sha512|shasum|get-filehash|checksum|--hash|\.sha256|verify=)"
    )
    for number, line in enumerate(lines, 1):
        if not command.search(line):
            continue
        url_match = _URL.search(line)
        target = url_match.group(0).rstrip(".,);") if url_match else ""
        if not (target and _ARCHIVE.search(urlsplit(target).path)):
            continue
        surrounding = "\n".join(lines[max(0, number - 3): number + 3])
        if checksum.search(line) or checksum.search(surrounding.replace(line, "")):
            continue
        findings.append(
            {
                "file": _text(filename, 300),
                "line": number,
                "tool": command.search(line).group(1),
                "url": redact_text(target)[:300],
                "reason": "binary downloaded without a pinned checksum",
                "command": redact_text(line)[:MAX_LINE_CHARS],
            }
        )
        if len(findings) >= MAX_FINDINGS:
            break
    return {
        "findings": findings,
        "summary": {"download_count": len(findings)},
    }


def detect_mutable_ci_images(document: Any) -> dict[str, Any]:
    """Identify CI images referenced only by a mutable tag (G-0746)."""
    source = document if isinstance(document, str) else _content_key(document)
    lines = _text(source, MAX_TEXT_CHARS).splitlines()
    images: list[dict[str, Any]] = []
    mutable_tags = frozenset(
        {"latest", "dev", "master", "main", "edge", "canary", "testing", "stable"}
    )
    reference = re.compile(
        r"(?i)(?:\bimage\s*[:=]\s*|\bFROM\s+|\buses\s*:\s*docker://|\bcontainer\s*:\s*)"
        r"([a-z0-9][\w./-]*(?::[\w.-]+)?(?:@sha256:[0-9a-f]{64})?)"
    )
    for number, line in enumerate(lines, 1):
        for match in reference.finditer(line):
            name = match.group(1)
            digest = "@sha256:" in name
            tag = name.rsplit(":", 1)[-1] if ":" in name.rsplit("/", 1)[-1] else ""
            reason = ""
            if not digest and (not tag or tag in mutable_tags):
                reason = "mutable or missing tag, no digest"
            images.append(
                {
                    "reference": name[:200],
                    "line": number,
                    "digest_pinned": digest,
                    "tag": tag,
                    "mutable": bool(reason),
                    "reason": reason,
                }
            )
            if len(images) >= MAX_FINDINGS:
                break
    return {
        "images": images,
        "mutable_count": sum(1 for row in images if row["mutable"]),
        "summary": {"image_count": len(images), "mutable_count": sum(1 for row in images if row["mutable"])},
    }


def license_report(source: Any, *, max_files: int = MAX_FILES) -> dict[str, Any]:
    """Aggregate licence declarations by directory and dependency origin (G-0747)."""
    files = collect_files(source, max_files=max_files)
    entries: list[dict[str, Any]] = []
    spdx = re.compile(r"SPDX-License-Identifier\s*:\s*([A-Za-z0-9.+-]+)")
    for scanned in files:
        name = Path(scanned.path).name.lower()
        directory = str(Path(scanned.path).parent).replace("\\", "/")
        if directory == ".":
            directory = "<root>"
        lines = scanned.text.splitlines()
        if name in ("license", "license.md", "license.txt", "copying", "copying.md"):
            found = spdx.search(scanned.text)
            license_name = found.group(1) if found else (lines[0].strip()[:120] if lines else "")
            entries.append(
                {"directory": directory, "origin": "license_file", "component": scanned.path,
                 "license": license_name, "file": scanned.path, "line": 1}
            )
            continue
        if name in ("cargo.toml", "pyproject.toml", "package.json", "composer.json"):
            for number, line in enumerate(lines, 1):
                if re.search(r"(?i)^\s*(license|licen[cs]e[s]?)\s*[:=]", line):
                    value = line.split(":", 1)[-1].split("=", 1)[-1].strip(" \"',")
                    entries.append(
                        {"directory": directory, "origin": "manifest", "component": name,
                         "license": value[:120], "file": scanned.path, "line": number}
                    )
            if name == "pyproject.toml":
                for number, line in enumerate(lines, 1):
                    match = re.search(r"License\s*::\s*([^\"\']+)", line)
                    if match:
                        entries.append(
                            {"directory": directory, "origin": "classifier", "component": name,
                             "license": match.group(1).strip()[:120],
                             "file": scanned.path, "line": number}
                        )
        if name.startswith("requirements") or name == "pipfile":
            for number, line in enumerate(lines, 1):
                match = re.search(r"(?i)#\s*license\s*[:=]\s*(\S+)", line)
                if match:
                    entries.append(
                        {"directory": directory, "origin": "dependency", "component": line.split("#")[0].strip()[:120],
                         "license": match.group(1)[:120], "file": scanned.path, "line": number}
                    )
        for number, line in enumerate(lines[:20], 1):
            match = spdx.search(line)
            if match and name not in ("license", "license.md", "license.txt", "copying"):
                entries.append(
                    {"directory": directory, "origin": "spdx_header", "component": scanned.path,
                     "license": match.group(1), "file": scanned.path, "line": number}
                )
    by_directory: dict[str, dict[str, Any]] = {}
    by_origin: dict[str, int] = {}
    for row in entries:
        group = by_directory.setdefault(row["directory"], {"count": 0, "licenses": {}})
        group["count"] += 1
        group["licenses"][row["license"]] = group["licenses"].get(row["license"], 0) + 1
        by_origin[row["origin"]] = by_origin.get(row["origin"], 0) + 1
    return {
        "entries": entries[:MAX_FINDINGS],
        "by_directory": dict(sorted(by_directory.items())),
        "by_origin": dict(sorted(by_origin.items())),
        "summary": {
            "entry_count": len(entries),
            "directory_count": len(by_directory),
            "unknown_count": sum(1 for row in entries if not row["license"]),
        },
    }


# ---------------------------------------------------------------------------
# G-0748..G-0750 -- ASVS mapping, PR view and Git diff parsing
# ---------------------------------------------------------------------------


def map_asvs(findings: Any, *, profile: str = "v4") -> dict[str, Any]:
    """Map code findings onto a curated, local set of OWASP ASVS requirements (G-0748)."""
    if profile != "v4":
        raise ValidationError("only the 'v4' ASVS profile is available offline")
    rows = _as_list(findings, "findings")
    mapped: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(rows):
        if isinstance(item, str):
            source_issue, label = item, _text(item, 200)
        else:
            entry = _as_dict(item, f"findings[{index}]")
            label = _text(entry.get("id") or entry.get("rule_id") or entry.get("title"), 200)
            source_issue = " ".join(
                _text(entry.get(field), 400)
                for field in ("message", "description", "category", "title", "rule_id")
            )
        lowered = source_issue.lower()
        matches: list[dict[str, str]] = []
        for keywords, requirement, description in _ASVS_MAP:
            if any(keyword in lowered for keyword in keywords):
                matches.append(
                    {"id": requirement, "description": description, "chapter": requirement.split(".")[0]}
                )
        row = {
            "index": index,
            "label": label,
            "requirements": matches[:10],
        }
        for match in matches:
            seen.add(match["id"])
        if matches:
            mapped.append(row)
        else:
            unmapped.append(row)
    by_requirement = [
        {
            "id": requirement,
            "count": sum(1 for row in mapped for item in row["requirements"] if item["id"] == requirement),
        }
        for requirement in sorted(seen)
    ]
    return {
        "profile": profile,
        "mapped": _findings(mapped),
        "unmapped": unmapped[:MAX_FINDINGS],
        "by_requirement": by_requirement,
        "summary": {"total": len(rows), "mapped": len(mapped), "unmapped": len(unmapped)},
    }


def security_pr_view(pr: Any, findings: Any = None) -> dict[str, Any]:
    """Build a security view of an imported pull request; never contacts a remote (G-0749)."""
    data = _as_dict(pr, "pull request")
    files = data.get("changed_files")
    if files is None:
        files = data.get("files")
    if files is None and isinstance(data.get("filename"), str):
        files = [data]
    if not isinstance(files, list):
        files = []
    changed: list[dict[str, Any]] = []
    paths: set[str] = set()
    for index, item in enumerate(files):
        entry = _as_dict(item, f"files[{index}]")
        path = _text(entry.get("filename") or entry.get("path") or entry.get("file"), 300)
        if path:
            paths.add(path)
        changed.append(
            {
                "path": path,
                "status": _text(entry.get("status"), 40),
                "additions": _positive_int(entry.get("additions")) or 0,
                "deletions": _positive_int(entry.get("deletions")) or 0,
                "patch_lines": len(entry.get("patch").splitlines())
                if isinstance(entry.get("patch"), str) else 0,
            }
        )
    finding_rows: list[dict[str, Any]] = []
    raw_findings = _as_list(findings, "findings")
    for index, item in enumerate(raw_findings):
        entry = _as_dict(item, f"findings[{index}]")
        path = _text(entry.get("file") or entry.get("path"), 300)
        finding_rows.append(
            {
                "rule_id": _text(entry.get("rule_id") or entry.get("id"), 200),
                "file": path,
                "line": _positive_int(entry.get("line") or entry.get("start_line")),
                "message": _text(entry.get("message"), 300),
                "within_change": path in paths,
                "raw_ref": f"pr:findings[{index}]",
            }
        )
    return {
        "pull_request": {
            "number": _positive_int(data.get("number")),
            "title": _text(data.get("title"), 300),
            "base": _text(data.get("base"), 200),
            "head": _text(data.get("head"), 200),
            "source": "imported (no remote access)",
        },
        "changed_files": changed[:MAX_FINDINGS],
        "findings": _findings(finding_rows),
        "summary": {
            "changed_file_count": len(changed),
            "finding_count": len(finding_rows),
            "in_change_count": sum(1 for row in finding_rows if row["within_change"]),
        },
    }


def parse_git_diff(text: Any) -> dict[str, Any]:
    """Parse a supplied unified Git diff into file/hunk/line context (G-0750)."""
    source = _text(text, MAX_TEXT_CHARS)
    files: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    hunk: dict[str, Any] | None = None
    old_line = new_line = 0
    header = re.compile(r"^diff --git\s+a/(.+?)\s+b/(.+)$")
    hunk_header = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    for raw in source.splitlines()[:MAX_YAML_LINES]:
        match = header.match(raw)
        if match:
            if current:
                files.append(current)
            current = {
                "old_path": _text(match.group(1), 300),
                "path": _text(match.group(2), 300),
                "hunks": [],
                "added_lines": 0,
                "removed_lines": 0,
            }
            hunk = None
            continue
        if current is None:
            continue
        if raw.startswith("--- ") or raw.startswith("+++ "):
            continue
        match = hunk_header.match(raw)
        if match:
            old_line = int(match.group(1))
            new_line = int(match.group(3))
            hunk = {
                "old_start": old_line,
                "new_start": new_line,
                "old_count": int(match.group(2) or 1),
                "new_count": int(match.group(4) or 1),
                "lines": [],
            }
            current["hunks"].append(hunk)
            continue
        if hunk is None or not raw:
            continue
        marker, body = raw[:1], raw[1:]
        if marker == "+":
            entry = {"kind": "added", "old_line": None, "new_line": new_line,
                     "text": _text(body, MAX_LINE_CHARS)}
            new_line += 1
            current["added_lines"] += 1
        elif marker == "-":
            entry = {"kind": "removed", "old_line": old_line, "new_line": None,
                     "text": _text(body, MAX_LINE_CHARS)}
            old_line += 1
            current["removed_lines"] += 1
        elif marker == " ":
            entry = {"kind": "context", "old_line": old_line, "new_line": new_line,
                     "text": _text(body, MAX_LINE_CHARS)}
            old_line += 1
            new_line += 1
        else:
            continue
        hunk["lines"].append(entry)
        if len(hunk["lines"]) > MAX_FINDINGS:
            break
    if current:
        files.append(current)
    return {
        "files": files[:MAX_FINDINGS],
        "summary": {
            "file_count": len(files),
            "hunk_count": sum(len(item["hunks"]) for item in files),
            "added_lines": sum(item["added_lines"] for item in files),
            "removed_lines": sum(item["removed_lines"] for item in files),
        },
    }


def findings_in_diff(diff: Any, findings: Any) -> dict[str, Any]:
    """Contextualise findings against parsed diff lines without any remote access (G-0750)."""
    report = diff if isinstance(diff, dict) else parse_git_diff(diff)
    files = report.get("files", []) if isinstance(report, dict) else []
    by_path: dict[str, list[dict[str, Any]]] = {}
    for item in files:
        by_path.setdefault(item.get("path", ""), []).append(item)
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(findings, "findings")):
        entry = _as_dict(item, f"findings[{index}]")
        path = _text(entry.get("file") or entry.get("path"), 300)
        line = _positive_int(entry.get("line") or entry.get("start_line"))
        status = "outside_diff"
        context = ""
        for file_entry in by_path.get(path, []):
            for hunk in file_entry.get("hunks", []):
                for row in hunk.get("lines", []):
                    if row.get("new_line") == line and row.get("kind") == "added":
                        status, context = "changed_line", row.get("text", "")
                        break
                    if row.get("new_line") == line and row.get("kind") == "context":
                        status, context = "context_line", row.get("text", "")
                        break
                if status != "outside_diff":
                    break
            if status != "outside_diff":
                break
        rows.append(
            {
                "file": path,
                "line": line,
                "rule_id": _text(entry.get("rule_id") or entry.get("id"), 200),
                "status": status,
                "context": redact_text(context)[:MAX_LINE_CHARS],
            }
        )
    return {
        "findings": _findings(rows),
        "summary": _summary(rows[:MAX_FINDINGS], "status"),
    }
