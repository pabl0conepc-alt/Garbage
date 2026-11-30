"""Sniper sources that wrap local command-line tools: Sherlock and Maigret
for public username presence, theHarvester for a domain's hosts.

Each runs only when its executable is on PATH (otherwise the connector
reports ``tool-missing``), with a time limit, in a temporary directory, and
with arguments passed as a list (never through a shell). A username found on
a site is a lead: the same name on two sites is not the same person.
theHarvester's e-mail addresses are discarded; only hosts and IPs are kept.
No connector here searches for people by CPF, phone or e-mail: only public
usernames supplied by the operator and passive hosts of a domain are queried.

**Validation status:** these connectors were tested only with an injected
runner and recorded tool output; the real executables were not installed or
run against live sites in this repository. Their parsers match the tools'
documented output, but a live run may differ by version. See
``docs/SNIPER_CONNECTORS_IMPROVEMENTS.md``.

Each connector also checks its executable before spawning it, even when
called directly, and masks credential-shaped text in its errors. The runtime
gate (``tool-missing``) still applies first in a normal run.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from ..intel import Connector, ConnectorContext, Finding, register_connector
from ..net import NetworkError
from ..redaction import mask_secrets

RUN: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run
# Patchable in tests; the runtime uses shutil.which through intel.tool_available.
TOOL_AVAILABLE: Callable[[str], str | None] = shutil.which
TOOL_TIMEOUT_SECONDS = 150
_SHERLOCK_LINE = re.compile(r"^\[\+\]\s*([^:]{1,80}):\s*(https?://\S+)\s*$")
_USERNAME = re.compile(r"[A-Za-z0-9_.-]{2,39}")
_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
LEAD = "public profile URL answered for this name; the same name on two sites is not the same person"


def _require_tool(name: str) -> None:
    """Refuse to spawn when the real runner has no such executable.

    An injected ``RUN`` stands in for the executable (recorded-output tests),
    so the PATH check applies only to the real subprocess runner.
    """
    if RUN is not subprocess.run:
        return
    if not TOOL_AVAILABLE(name):
        raise NetworkError(f"{name} is not installed on this machine")


def _gated(tool: str, run: Callable[[ConnectorContext], list[Finding]]) -> Callable[[ConnectorContext], list[Finding]]:
    """Attach the tool gate and error masking to a CLI connector function."""
    def wrapped(context: ConnectorContext) -> list[Finding]:
        _require_tool(tool)
        try:
            return run(context)
        except NetworkError as exc:
            raise NetworkError(mask_secrets(exc)) from exc

    return wrapped


def _run(arguments: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
    try:
        return RUN(arguments, cwd=cwd, capture_output=True, text=True, timeout=TOOL_TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired as exc:
        raise NetworkError(f"{arguments[0]} timed out after {TOOL_TIMEOUT_SECONDS} s") from exc
    except OSError as exc:
        raise NetworkError(mask_secrets(f"{arguments[0]} could not start: {exc.strerror or exc}")) from exc


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _username(context: ConnectorContext) -> str:
    if not _USERNAME.fullmatch(context.query_value):
        raise NetworkError("username has characters the tools do not accept")
    return context.query_value


def _sherlock(context: ConnectorContext) -> list[Finding]:
    name = _username(context)
    with tempfile.TemporaryDirectory(prefix="sniper-sherlock-") as folder:
        done = _run(["sherlock", name, "--print-found", "--no-color", "--timeout", "10", "--folderoutput", folder], folder)
    if done.returncode not in (0, 1) and not done.stdout:
        raise NetworkError(f"sherlock exited with code {done.returncode}")
    digest = _digest(done.stdout)
    findings: list[Finding] = []
    for line in done.stdout.splitlines():
        match = _SHERLOCK_LINE.match(line.strip())
        if match:
            findings.append(Finding("account", match.group(2), {"site": match.group(1).strip(), "tool": "sherlock", "meaning": LEAD}, match.group(2), digest))
    return findings


def _maigret(context: ConnectorContext) -> list[Finding]:
    name = _username(context)
    with tempfile.TemporaryDirectory(prefix="sniper-maigret-") as folder:
        done = _run(
            ["maigret", name, "--json", "simple", "--folderoutput", folder, "--no-progressbar", "--no-color", "--timeout", "10", "--top-sites", "200"],
            folder,
        )
        reports = sorted(Path(folder).glob("*.json"))
        text = reports[0].read_text(encoding="utf-8", errors="replace") if reports else ""
    if not text:
        raise NetworkError(f"maigret produced no report (exit code {done.returncode})")
    try:
        report: dict[str, Any] = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NetworkError("maigret report is not valid JSON") from exc
    digest = _digest(text)
    findings: list[Finding] = []
    for site, entry in report.items():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status") or {}
        state = status.get("status") if isinstance(status, dict) else ""
        url = (status.get("url") if isinstance(status, dict) else "") or entry.get("url_user", "")
        if state == "Claimed" and url:
            findings.append(Finding("account", str(url)[:500], {"site": str(site)[:80], "tool": "maigret", "meaning": LEAD}, str(url)[:500], digest))
    return findings


def _theharvester(context: ConnectorContext) -> list[Finding]:
    domain = str(context.query_value).strip().lower().rstrip(".")
    if not _HOST.fullmatch(domain):
        raise NetworkError("theHarvester needs a domain name; hostnames with spaces or paths are refused")
    with tempfile.TemporaryDirectory(prefix="sniper-harvester-") as folder:
        _run(["theHarvester", "-d", domain, "-b", "crtsh,hackertarget,rapiddns,otx", "-f", str(Path(folder) / "out")], folder)
        reports = sorted(Path(folder).glob("out*.json"))
        text = reports[0].read_text(encoding="utf-8", errors="replace") if reports else ""
    if not text:
        raise NetworkError("theHarvester produced no JSON report")
    try:
        report = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NetworkError("theHarvester report is not valid JSON") from exc
    digest = _digest(text)
    findings: list[Finding] = []
    for entry in report.get("hosts") or []:
        host, _, address = str(entry).partition(":")
        host = host.strip().lower().rstrip(".")
        if _HOST.match(host) and (host == domain or host.endswith("." + domain)):
            findings.append(Finding("subdomain", host, {"tool": "theHarvester", "address": address.strip()}, "", digest))
    for address in report.get("ips") or []:
        if _IP.match(str(address).strip()):
            findings.append(Finding("dns-a", str(address).strip(), {"tool": "theHarvester"}, "", digest))
    # report["emails"] is deliberately ignored: addresses of people stay out.
    return findings


for _connector in (
    Connector("sherlock", "Sherlock", "Public profiles answering for a username on hundreds of sites (local sherlock tool).",
              ("username",), _gated("sherlock", _sherlock), network=True, rate_per_minute=2, ttl_seconds=6 * 3600,
              source_url="https://github.com/sherlock-project/sherlock", timeout_seconds=170, requires_tool="sherlock"),
    Connector("maigret", "Maigret", "Public profiles answering for a username on the 200 most popular sites (local maigret tool).",
              ("username",), _gated("maigret", _maigret), network=True, rate_per_minute=2, ttl_seconds=6 * 3600,
              source_url="https://github.com/soxoj/maigret", timeout_seconds=170, requires_tool="maigret"),
    Connector("theharvester", "theHarvester", "Hosts and IPs of a domain from passive sources (local theHarvester tool; e-mail addresses discarded).",
              ("domain",), _gated("theHarvester", _theharvester), network=True, rate_per_minute=2, ttl_seconds=24 * 3600,
              source_url="https://github.com/laramies/theHarvester", timeout_seconds=170, requires_tool="theHarvester"),
):
    register_connector(_connector)
