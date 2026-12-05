"""SARIF support for static analyser output (catalogue area 15).

Three small, offline helpers:

- :func:`validate_sarif` checks the envelope of a SARIF document (version,
  ``runs``, ``tool.driver.name`` and ``results``) and returns a compact
  summary.
- :func:`extract_regions` reads bounded excerpts of local files referenced by
  SARIF regions. It never writes to disk and rejects paths that escape the
  given source root (``..``, absolute paths outside the root, remote URIs and
  symlinks that lead elsewhere).
- :func:`map_cwe` resolves CWE identifiers through a local catalogue of
  descriptions and categories.

This module only deals with code regions and weakness labels. It does not
import vulnerabilities and makes no network calls.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .errors import ValidationError

SUPPORTED_VERSIONS = frozenset({"2.0.0", "2.1.0"})
DEFAULT_MAX_REGIONS = 100
DEFAULT_MAX_LINES = 20
DEFAULT_MAX_LINE_CHARS = 200
DEFAULT_MAX_SNIPPET_CHARS = 2000
DEFAULT_MAX_FILE_BYTES = 2_000_000

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_CWE = re.compile(r"(?i)\bcwe[\s:_\-]*0*(\d{1,6})\b")
_LEADING_NUMBER = re.compile(r"^0*(\d{1,6})\b")

# Local, offline catalogue: CWE number -> (description, category).
CWE_CATALOG: dict[int, tuple[str, str]] = {
    20: ("Improper Input Validation", "Input Validation"),
    22: ("Path Traversal ('../')", "Path & File"),
    23: ("Relative Path Traversal", "Path & File"),
    35: ("Path Traversal: '.../...//'", "Path & File"),
    59: ("Improper Link Resolution Before File Access ('Link Following')", "Path & File"),
    73: ("External Control of File Name or Path", "Path & File"),
    74: ("Improper Neutralization of Special Elements in Output", "Injection"),
    78: ("Improper Neutralization of Special Elements used in an OS Command", "Injection"),
    79: ("Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "Injection"),
    89: ("Improper Neutralization of Special Elements used in an SQL Command", "Injection"),
    90: ("Improper Neutralization of Special Elements used in an LDAP Command", "Injection"),
    91: ("XML Injection (aka Blind XPath Injection)", "Injection"),
    94: ("Improper Control of Generation of Code ('Code Injection')", "Injection"),
    95: ("Improper Neutralization of Special Elements in an Expression Language Statement", "Injection"),
    98: ("Improper Control of Filename for Include/Require Statement in PHP Program", "Injection"),
    116: ("Improper Encoding or Escaping of Output", "Injection"),
    119: ("Improper Restriction of Operations within the Bounds of a Memory Buffer", "Memory Safety"),
    125: ("Out-of-bounds Read", "Memory Safety"),
    200: ("Exposure of Sensitive Information to an Unauthorized Actor", "Information Exposure"),
    209: ("Generation of Error Message Containing Sensitive Information", "Information Exposure"),
    250: ("Execution with Unnecessary Privileges", "Configuration"),
    257: ("Storing Passwords in a Recoverable Format", "Credentials"),
    269: ("Improper Privilege Management", "Authorization"),
    276: ("Incorrect Default Permissions", "Configuration"),
    287: ("Improper Authentication", "Authentication"),
    306: ("Missing Authentication for Critical Function", "Authentication"),
    307: ("Improper Restriction of Excessive Authentication Attempts", "Authentication"),
    312: ("Cleartext Storage of Sensitive Information", "Cryptography"),
    319: ("Cleartext Transmission of Sensitive Information", "Cryptography"),
    327: ("Use of a Broken or Risky Cryptographic Algorithm", "Cryptography"),
    328: ("Use of Weak Hash", "Cryptography"),
    330: ("Use of Insufficiently Random Values", "Cryptography"),
    338: ("Use of Cryptographically Weak Pseudo-Random Number Generator", "Cryptography"),
    347: ("Improper Verification of Cryptographic Signature", "Cryptography"),
    352: ("Cross-Site Request Forgery", "Request Forgery"),
    400: ("Uncontrolled Resource Consumption", "Resource Management"),
    401: ("Missing Release of Memory after Effective Lifetime", "Memory Safety"),
    415: ("Double Free", "Memory Safety"),
    416: ("Use After Free", "Memory Safety"),
    426: ("Untrusted Search Path", "Path & File"),
    427: ("Uncontrolled Search Path Element", "Path & File"),
    434: ("Unrestricted Upload of File with Dangerous Type", "File Handling"),
    476: ("NULL Pointer Dereference", "Memory Safety"),
    494: ("Download of Code Without Integrity Check", "Supply Chain"),
    502: ("Deserialization of Untrusted Data", "Deserialization"),
    521: ("Weak Password Requirements", "Credentials"),
    522: ("Insufficiently Protected Credentials", "Credentials"),
    532: ("Insertion of Sensitive Information into Log File", "Information Exposure"),
    601: ("URL Redirection to Untrusted Site ('Open Redirect')", "Redirect"),
    611: ("Improper Restriction of XML External Entity Reference", "XML"),
    639: ("Authorization Bypass Through User-Controlled Key", "Authorization"),
    643: ("Improper Neutralization of Special Elements used in an XPath Expression", "Injection"),
    732: ("Incorrect Permission Assignment for Critical Resource", "Configuration"),
    770: ("Allocation of Resources Without Limits or Throttling", "Resource Management"),
    772: ("Missing Release of Resource after Effective Lifetime", "Resource Management"),
    776: ("Improper Restriction of Recursive Entity References in DTDs", "XML"),
    787: ("Out-of-bounds Write", "Memory Safety"),
    798: ("Use of Hard-coded Credentials", "Credentials"),
    799: ("Improper Control of Interaction Frequency", "Resource Management"),
    807: ("Reliance on Untrusted Inputs in a Security Decision", "Input Validation"),
    829: ("Inclusion of Functionality from Untrusted Control Sphere", "Supply Chain"),
    862: ("Missing Authorization", "Authorization"),
    863: ("Incorrect Authorization", "Authorization"),
    918: ("Server-Side Request Forgery", "Request Forgery"),
    1104: ("Use of Unmaintained Third Party Components", "Supply Chain"),
    1188: ("Insecure Default Initialization of Resource", "Configuration"),
    1284: ("Improper Validation of Specified Quantity in Input", "Input Validation"),
    1321: ("Prototype Pollution (Improper Neutralization in Template Engines)", "Input Validation"),
    1392: ("Use of Default Credentials", "Credentials"),
}


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _message_text(result: dict[str, Any]) -> str:
    message = result.get("message")
    if not isinstance(message, dict):
        return ""
    text = message.get("text")
    return text if isinstance(text, str) else ""


def validate_sarif(data: Any) -> dict[str, Any]:
    """Validate a SARIF document and return a compact, normalised summary.

    Checks the version against :data:`SUPPORTED_VERSIONS` and requires a
    non-empty ``runs`` list. Every run must have ``tool.driver.name`` (a
    non-empty string) and a ``results`` list; every result must be an object
    with string ``ruleId``/``level`` when present and an object ``message``
    with an optional string ``text``. A run with zero results is valid.

    Raises :class:`~garbage_intel.errors.ValidationError` on any violation.
    The returned dict has ``version``, ``runs`` (each with ``tool`` and
    normalised ``results``), ``run_count`` and ``result_count``.
    """
    if not isinstance(data, dict):
        raise ValidationError("SARIF document must be a JSON object")

    version = data.get("version")
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        allowed = ", ".join(sorted(SUPPORTED_VERSIONS))
        raise ValidationError(
            f"unsupported SARIF version {version!r}; expected {allowed}"
        )

    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValidationError("SARIF 'runs' must be a non-empty list")

    summaries: list[dict[str, Any]] = []
    result_count = 0
    for index, run in enumerate(runs):
        where = f"runs[{index}]"
        if not isinstance(run, dict):
            raise ValidationError(f"{where} must be an object")
        tool = run.get("tool")
        if not isinstance(tool, dict):
            raise ValidationError(f"{where}.tool must be an object")
        driver = tool.get("driver")
        if not isinstance(driver, dict):
            raise ValidationError(f"{where}.tool.driver must be an object")
        name = driver.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValidationError(
                f"{where}.tool.driver.name must be a non-empty string"
            )
        results = run.get("results")
        if not isinstance(results, list):
            raise ValidationError(f"{where}.results must be a list")

        result_summaries: list[dict[str, str]] = []
        for r_index, result in enumerate(results):
            r_where = f"{where}.results[{r_index}]"
            if not isinstance(result, dict):
                raise ValidationError(f"{r_where} must be an object")
            for key in ("ruleId", "level"):
                value = result.get(key)
                if value is not None and not isinstance(value, str):
                    raise ValidationError(f"{r_where}.{key} must be a string")
            message = result.get("message")
            if message is not None and not isinstance(message, dict):
                raise ValidationError(f"{r_where}.message must be an object")
            if isinstance(message, dict):
                text_value = message.get("text")
                if text_value is not None and not isinstance(text_value, str):
                    raise ValidationError(f"{r_where}.message.text must be a string")
            text = _message_text(result)
            result_summaries.append(
                {
                    "rule_id": result.get("ruleId") or "",
                    "level": result.get("level") or "warning",
                    "message": text,
                }
            )

        summaries.append({"tool": name.strip(), "results": result_summaries})
        result_count += len(result_summaries)

    return {
        "version": version,
        "runs": summaries,
        "run_count": len(summaries),
        "result_count": result_count,
    }


def _locations(result: dict[str, Any]):
    """Yield ``(region, artifactLocation)`` pairs from a SARIF result."""
    locations = result.get("locations")
    if not isinstance(locations, list):
        return
    for location in locations:
        if not isinstance(location, dict):
            continue
        physical = location.get("physicalLocation")
        if not isinstance(physical, dict):
            continue
        region = physical.get("region")
        artifact = physical.get("artifactLocation")
        yield (
            region if isinstance(region, dict) else {},
            artifact if isinstance(artifact, dict) else {},
        )


def _local_path(uri: str, root: Path) -> Path | None:
    """Resolve a SARIF artifact URI to a regular path inside ``root``.

    Returns ``None`` for remote URIs, traversal (``..``, including percent
    encoded), UNC paths, Windows drive paths on other systems, NUL characters
    and anything whose resolved location leaves ``root`` (symlinks included).
    On Windows a drive path is accepted only when it resolves inside ``root``.
    """
    text = uri.strip()
    if not text or "\x00" in text:
        return None
    for _ in range(4):  # catch multiple percent-encoding layers
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
        if "\x00" in text:
            return None

    # "C:\\src\\app.js" would otherwise parse as a URI with scheme "c" and be
    # refused as remote before the drive-letter handling below sees it.
    match = None if _WINDOWS_DRIVE.match(text) and text[2:3] in ("", "\\", "/") else _SCHEME.match(text)
    absolute = False
    if _WINDOWS_DRIVE.match(text):
        # ``C:\\evidence\\app.js`` also matches the URL-scheme shape, so a drive
        # letter has to be recognised before the scheme is interpreted.
        if os.name != "nt":
            return None
        absolute = True
        match = None
    if match:
        if match.group(1).lower() != "file":
            return None  # http(s), note, data, ... are not local files
        rest = text[match.end() :]
        if rest.startswith("//"):
            authority, slash, tail = rest[2:].partition("/")
            if authority and authority.lower() != "localhost":
                return None
            rest = "/" + tail if slash else "/"
        text = rest

    if text.startswith("//"):
        return None  # UNC share: no portable root mapping
    if text.startswith("/") and _WINDOWS_DRIVE.match(text[1:]):
        # ``file:///C:/...`` and ``/C:/...`` lose their drive on Windows unless
        # the leading separator added by the URI form is dropped.
        if os.name != "nt":
            return None
        text = text[1:]
        absolute = True

    text = text.replace("\\", "/")
    absolute = absolute or text.startswith("/")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None

    candidate = Path(text) if absolute else root.joinpath(*parts)
    try:
        resolved = candidate.resolve()
        common = os.path.commonpath([str(root), str(resolved)])
    except (OSError, RuntimeError, ValueError):
        return None
    if common != str(root):
        return None
    return resolved


def _read_excerpt(
    path: Path, start: int, end: int, max_lines: int, max_line_chars: int
) -> list[dict[str, Any]]:
    end = min(end, start + max_lines - 1)
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if number < start:
                continue
            if number > end:
                break
            text = line.rstrip("\r\n")
            rows.append(
                {
                    "number": number,
                    "text": text[:max_line_chars],
                    "truncated": len(text) > max_line_chars,
                }
            )
            if len(rows) >= max_lines:
                break
    return rows


def extract_regions(
    data: Any,
    source_root: str | os.PathLike[str],
    *,
    max_regions: int = DEFAULT_MAX_REGIONS,
    max_lines: int = DEFAULT_MAX_LINES,
    max_line_chars: int = DEFAULT_MAX_LINE_CHARS,
    max_snippet_chars: int = DEFAULT_MAX_SNIPPET_CHARS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[dict[str, Any]]:
    """Return bounded code excerpts for the regions referenced by ``data``.

    Files are opened read-only beneath ``source_root``; nothing is ever
    written. A region is included when its file can be read inside the root
    (``source`` = ``"file"``), or, failing that, when the SARIF document
    embeds ``region.snippet.text`` (``source`` = ``"sarif"``). Unsafe paths
    and unreadable/missing files with no embedded snippet are skipped.

    Each entry contains ``uri``, ``path`` (relative to the root, empty for
    SARIF-only snippets), ``rule_id``, ``start_line``/``end_line``,
    ``start_column``/``end_column`` (nullable), ``lines`` (number/text/
    truncated rows), ``text``, ``source`` and ``truncated``. The keyword
    limits bound the number of regions, lines, characters per line, embedded
    snippet size and file size.
    """
    if not isinstance(data, dict):
        raise ValidationError("SARIF document must be a JSON object")
    root = Path(source_root).expanduser().resolve()
    if not root.is_dir():
        raise ValidationError("source_root must be an existing directory")

    found: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id = result.get("ruleId")
            rule_id = rule_id if isinstance(rule_id, str) else ""
            for region, artifact in _locations(result):
                if len(found) >= max_regions:
                    return found
                uri = artifact.get("uri")
                if not isinstance(uri, str) or not uri.strip():
                    continue
                start_line = _positive_int(region.get("startLine"))
                end_line = _positive_int(region.get("endLine"))
                if start_line and end_line and end_line < start_line:
                    end_line = start_line
                snippet = region.get("snippet")
                embedded = snippet.get("text") if isinstance(snippet, dict) else None
                embedded = embedded if isinstance(embedded, str) else ""

                path = _local_path(uri, root)
                rows: list[dict[str, Any]] = []
                if (
                    path is not None
                    and path.is_file()
                    and path.stat().st_size <= max_file_bytes
                ):
                    first = start_line or 1
                    try:
                        rows = _read_excerpt(
                            path, first, end_line or first, max_lines, max_line_chars
                        )
                    except OSError:
                        rows = []
                if rows:
                    text = "\n".join(row["text"] for row in rows)
                    truncated = any(row["truncated"] for row in rows) or bool(
                        end_line and end_line > (start_line or 1) + max_lines - 1
                    )
                    source = "file"
                    relative = path.relative_to(root).as_posix()
                elif embedded:
                    rows = []
                    text = embedded[:max_snippet_chars]
                    truncated = len(embedded) > max_snippet_chars
                    source = "sarif"
                    relative = ""
                else:
                    continue

                found.append(
                    {
                        "uri": uri,
                        "path": relative,
                        "rule_id": rule_id,
                        "start_line": start_line,
                        "end_line": end_line,
                        "start_column": _positive_int(region.get("startColumn")),
                        "end_column": _positive_int(region.get("endColumn")),
                        "lines": rows,
                        "text": text,
                        "source": source,
                        "truncated": truncated,
                    }
                )
    return found


def _cwe_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 999999 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or re.match(r"(?i)^cve\b", text):
        return None
    match = _CWE.search(text) or _LEADING_NUMBER.match(text)
    if not match:
        return None
    number = int(match.group(1))
    return number if 1 <= number <= 999999 else None


def map_cwe(ids: Any) -> list[dict[str, Any]]:
    """Resolve CWE identifiers through the local :data:`CWE_CATALOG`.

    ``ids`` may be a single identifier (``"CWE-79"``, ``79``) or an iterable
    of them. Labels such as ``"cwe-0079: XSS"`` are normalised to ``CWE-79``.
    Duplicates and unrecognised values are skipped. The result preserves
    input order, with ``id``, ``number``, ``description``, ``category`` and
    ``known`` for each entry; unknown numbers get ``"Unmapped"`` as category.
    No network access is performed.
    """
    if ids is None:
        values: list[Any] = []
    elif isinstance(ids, (str, int, bool)):
        values = [ids]
    else:
        try:
            values = list(ids)
        except TypeError as exc:
            raise ValidationError(
                "ids must be a CWE identifier or an iterable of identifiers"
            ) from exc

    mapped: list[dict[str, Any]] = []
    seen: set[int] = set()
    for value in values:
        number = _cwe_number(value)
        if number is None or number in seen:
            continue
        seen.add(number)
        description, category = CWE_CATALOG.get(
            number, ("Unknown CWE identifier", "Unmapped")
        )
        mapped.append(
            {
                "id": f"CWE-{number}",
                "number": number,
                "description": description,
                "category": category,
                "known": number in CWE_CATALOG,
            }
        )
    return mapped
