"""Offline readers and comparators for Unix-like system artifacts (area 04).

This module implements catalogue items **G-0176 through G-0200**: log
rotation, udev, declarative network configuration, nftables/iptables/pf,
kernel modules and parameters, dmesg, crash/core metadata, service logs,
DNS, PAM, sudoers, set-ID files, ACLs, xattrs, SELinux/AppArmor and a
per-distribution artifact checklist.

Everything works on text or bytes **already in memory**. No command is run,
no file, device or socket is opened, no module is loaded and no dump is
executed. Paths are treated as opaque labels supplied by the caller, never
as locations to read. External-debugger integration (G-0187) only builds a
description of a future operator action; it does not perform it.

Only the Python standard library is used. Records that cannot be parsed are
skipped with a note rather than aborting an entire inventory. Outputs
deliberately avoid account/person identifiers: principals found in logs are
redacted and sudoers rules are counted, never reproduced.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

__all__ = [
    "ArtifactReport",
    "MAX_ITEMS",
    "CRASH_DUMP_MAGICS",
    "FAMILY_ARTIFACTS",
    "LSATTR_FLAGS",
    "SERVICE_LOG_PATTERNS",
    "NETWORK_FIELD_ALIASES",
    "parse_log_rotations",
    "parse_udev_inventory",
    "parse_network_declarations",
    "compare_network_configs",
    "parse_ip_routes",
    "parse_ip_rules",
    "compare_ip_snapshots",
    "parse_nftables_ruleset",
    "parse_iptables_save",
    "parse_pf_config",
    "parse_kernel_modules",
    "parse_kernel_cmdline",
    "compare_kernel_cmdlines",
    "parse_sysctl_config",
    "check_sysctl_baseline",
    "parse_dmesg",
    "build_crash_debug_plan",
    "classify_core_dump",
    "inspect_core_dumps",
    "parse_coredumpctl_info",
    "parse_service_logs",
    "parse_ip_interfaces",
    "compare_interface_snapshots",
    "parse_dns_resolver_config",
    "compare_resolver_snapshots",
    "parse_pam_config",
    "check_pam_baseline",
    "parse_sudoers_text",
    "map_sudoers",
    "find_setid_files",
    "parse_posix_acl",
    "compare_directory_snapshots",
    "parse_extended_attributes",
    "parse_selinux_avc",
    "group_avc_denials",
    "parse_apparmor_logs",
    "checklist_for_family",
    "build_artifact_checklist",
    "compare_snapshot_items",
]

MAX_ITEMS = 20_000

CRASH_DUMP_MAGICS: dict[str, bytes] = {
    "elf": b"\x7fELF",
    "kdump": b"KDUMP",
    "gzip": b"\x1f\x8b",
    "xz": b"\xfd7zXZ",
    "zstd": b"\x28\xb5\x2f\xfd",
    "bzip2": b"BZh",
}

LSATTR_FLAGS: dict[str, str] = {
    "i": "immutable",
    "a": "append_only",
    "A": "no_atime",
    "d": "no_dump",
    "s": "secure_delete",
    "u": "undelete",
    "S": "synchronous",
    "c": "compressed",
    "j": "journaled",
    "t": "tail_merging",
    "D": "sync_directory",
}

NETWORK_FIELD_ALIASES: dict[str, str] = {
    "method": "dhcp",
    "dhcp": "dhcp",
    "dhcp4": "dhcp4",
    "dhcp6": "dhcp6",
    "address": "addresses",
    "addresses": "addresses",
    "gateway": "gateway",
    "dns": "dns",
    "domains": "domains",
    "domain": "domains",
    "search": "domains",
    "dnssearch": "domains",
    "gateway4": "gateway",
    "macaddress": "macaddress",
    "clonedmacaddress": "clonedmacaddress",
}

SERVICE_LOG_PATTERNS: dict[str, tuple[tuple[str, str], ...]] = {
    "openssh": (
        (r"Accepted\s+(\S+)", "auth_accept"),
        (r"Failed\s+\S+\s+for", "auth_failure"),
        (r"Connection from", "connection"),
        (r"Disconnect(?:ed|ing) from", "disconnect"),
        (r"session opened", "session_open"),
        (r"Invalid user", "invalid_principal"),
        (r"error:", "error"),
    ),
    "openvpn": (
        (r"Initialization Sequence Completed", "tunnel_ready"),
        (r"Peer Connection Initiated", "peer_connected"),
        (r"AUTH: Received control message", "auth_message"),
        (r"TLS: |TLS handshake", "tls"),
        (r"SIGTERM|SIGUSR1|event :", "signal"),
        (r"ERROR:|error=", "error"),
    ),
    "wireguard": (
        (r"Receiving handshake initiation", "handshake_initiation"),
        (r"Sending handshake response", "handshake_response"),
        (r"handshake completed", "handshake_complete"),
        (r"peer .*has no known endpoint", "peer_unresolved"),
        (r"Invalid handshake initiation", "invalid_handshake"),
    ),
}

FAMILY_ARTIFACTS: dict[str, tuple[dict[str, str], ...]] = {
    "debian": (
        {"id": "auth-log", "path": "/var/log/auth.log", "description": "authentication log"},
        {"id": "syslog", "path": "/var/log/syslog", "description": "system log"},
        {"id": "dpkg-log", "path": "/var/log/dpkg.log", "description": "dpkg transactions"},
        {"id": "apt-history", "path": "/var/log/apt/history.log", "description": "APT transactions"},
        {"id": "dpkg-status", "path": "/var/lib/dpkg/status", "description": "installed package metadata"},
        {"id": "logrotate", "path": "/etc/logrotate.conf", "description": "log rotation policy"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
        {"id": "journal", "path": "/var/log/journal/", "description": "journal export source"},
        {"id": "coredumps", "path": "/var/lib/systemd/coredump/", "description": "coredump metadata"},
    ),
    "fedora": (
        {"id": "secure-log", "path": "/var/log/secure", "description": "authentication log"},
        {"id": "messages-log", "path": "/var/log/messages", "description": "system log"},
        {"id": "audit-log", "path": "/var/log/audit/audit.log", "description": "auditd records"},
        {"id": "dnf-log", "path": "/var/log/dnf.log", "description": "DNF transactions"},
        {"id": "rpm-db", "path": "/var/lib/rpm/", "description": "RPM package metadata"},
        {"id": "selinux-config", "path": "/etc/selinux/config", "description": "SELinux mode declaration"},
        {"id": "networkd", "path": "/etc/systemd/network/", "description": "systemd-networkd declarations"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
        {"id": "coredumps", "path": "/var/lib/systemd/coredump/", "description": "coredump metadata"},
    ),
    "arch": (
        {"id": "pacman-log", "path": "/var/log/pacman.log", "description": "Pacman transactions"},
        {"id": "pacman-local", "path": "/var/lib/pacman/local/", "description": "local package metadata"},
        {"id": "pacman-conf", "path": "/etc/pacman.conf", "description": "package manager declaration"},
        {"id": "journal", "path": "/var/log/journal/", "description": "journal export source"},
        {"id": "networkd", "path": "/etc/systemd/network/", "description": "systemd-networkd declarations"},
        {"id": "sudoers", "path": "/etc/sudoers", "description": "sudo policy declaration"},
        {"id": "logrotate", "path": "/etc/logrotate.conf", "description": "log rotation policy"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
    ),
    "alpine": (
        {"id": "messages-log", "path": "/var/log/messages", "description": "system log"},
        {"id": "apk-installed", "path": "/var/lib/apk/db/installed", "description": "APK package metadata"},
        {"id": "apk-conf", "path": "/etc/apk/", "description": "package manager declarations"},
        {"id": "openrc", "path": "/etc/init.d/", "description": "OpenRC service declarations"},
        {"id": "network-conf", "path": "/etc/network/", "description": "network declarations"},
        {"id": "sysctl", "path": "/etc/sysctl.conf", "description": "kernel parameter declaration"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
    ),
    "freebsd": (
        {"id": "auth-log", "path": "/var/log/auth.log", "description": "authentication log"},
        {"id": "messages-log", "path": "/var/log/messages", "description": "system log"},
        {"id": "pkg-db", "path": "/var/db/pkg/", "description": "pkg package metadata"},
        {"id": "pf-conf", "path": "/etc/pf.conf", "description": "packet filter declaration"},
        {"id": "rc-conf", "path": "/etc/rc.conf", "description": "service declarations"},
        {"id": "sysctl", "path": "/etc/sysctl.conf", "description": "kernel parameter declaration"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
    ),
    "openbsd": (
        {"id": "authlog", "path": "/var/log/authlog", "description": "authentication log"},
        {"id": "messages-log", "path": "/var/log/messages", "description": "system log"},
        {"id": "daemon-log", "path": "/var/log/daemon", "description": "daemon log"},
        {"id": "pkg-db", "path": "/var/db/pkg/", "description": "pkg_add package metadata"},
        {"id": "pf-conf", "path": "/etc/pf.conf", "description": "packet filter declaration"},
        {"id": "rc-conf-local", "path": "/etc/rc.conf.local", "description": "service declarations"},
        {"id": "sudoers", "path": "/etc/sudoers", "description": "sudo policy declaration"},
        {"id": "sshd-config", "path": "/etc/ssh/sshd_config", "description": "SSH server declaration"},
    ),
}


# ---------------------------------------------------------------------------
# Shared helpers


@dataclass
class ArtifactReport:
    """Common shape for every parser: normalized items, summary and notes."""

    items: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": self.items,
            "summary": dict(self.summary),
            "notes": list(self.notes),
        }


def _text(value: Any, name: str) -> str:
    """Accept in-memory text/bytes only; refuse paths and streams."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    raise TypeError(f"{name} must be text or bytes already in memory")


def _lines(text: str) -> Iterable[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), 1):
        yield number, line.rstrip("\r")


def _strip_comment(line: str) -> str:
    """Remove a shell-style comment without touching quoted '#'. """
    quote = ""
    for index, char in enumerate(line):
        if char in "\"'":
            quote = "" if quote == char else (quote or char)
        elif char == "#" and not quote:
            return line[:index]
    return line


def _note(notes: list[str], message: str) -> None:
    if message not in notes:
        notes.append(message)


def _count(values: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))


def _iso_from_epoch(value: float | int | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_timestamp(value: Any) -> tuple[str | None, float | None]:
    if isinstance(value, bool) or value is None:
        return None, None
    if isinstance(value, (int, float)):
        return _iso_from_epoch(value), float(value)
    if not isinstance(value, str):
        return None, None
    token = value.strip()
    if not token:
        return None, None
    if token.lstrip("+-").isdigit():
        return _iso_from_epoch(float(token)), float(token)
    try:
        moment = datetime.fromisoformat(token.replace("Z", "+00:00"))
    except ValueError:
        return None, None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), moment.timestamp()


def _tokens(text: str) -> list[str]:
    return text.replace(";", " ; ").split()


def _canonical(item: Mapping[str, Any], keys: Iterable[str] | None = None) -> str:
    if keys is not None:
        return "|".join(str(item.get(key, "")) for key in keys)
    return json.dumps(item, sort_keys=True, default=str)


def compare_snapshot_items(
    first: Iterable[Mapping[str, Any]],
    second: Iterable[Mapping[str, Any]],
    *,
    keys: Iterable[str] | None = None,
) -> ArtifactReport:
    """Diff two lists of normalized records by identity fields.

    ``status`` is ``added``, ``removed`` or ``changed``; ``changes`` maps
    each differing field to its before/after values. Used by the route,
    interface and resolver snapshot comparators.
    """
    key_list = tuple(keys) if keys is not None else None
    before = {_canonical(item, key_list): dict(item) for item in first}
    after = {_canonical(item, key_list): dict(item) for item in second}
    report = ArtifactReport()
    for key in sorted(before.keys() - after.keys()):
        report.items.append({"key": key, "status": "removed", "changes": {}})
    for key in sorted(after.keys() - before.keys()):
        report.items.append({"key": key, "status": "added", "changes": {}})
    for key in sorted(before.keys() & after.keys()):
        changes = {}
        for name in sorted(set(before[key]) | set(after[key])):
            if before[key].get(name) != after[key].get(name):
                changes[name] = {"before": before[key].get(name), "after": after[key].get(name)}
        if changes:
            report.items.append({"key": key, "status": "changed", "changes": changes})
    report.summary = {
        "before_count": len(before),
        "after_count": len(after),
        "added": sum(1 for item in report.items if item["status"] == "added"),
        "removed": sum(1 for item in report.items if item["status"] == "removed"),
        "changed": sum(1 for item in report.items if item["status"] == "changed"),
    }
    return report


def _redact_principals(message: str) -> str:
    """Drop account-like tokens from log messages (no person profiling)."""
    message = re.sub(
        r"\b(for|user|USER|ruser|RUSER|logname|LOGNAME|uid|UID)\s+([^\s,]+)",
        r"\1 <redacted>",
        message,
    )
    message = re.sub(
        r"\b(?:USER|user|RUSER|ruser|LOGNAME|logname|UID|uid)=([^\s,]+)",
        "user=<redacted>",
        message,
    )
    return message


# ---------------------------------------------------------------------------
# G-0176: log rotation reconstruction


_ROTATION_RE = re.compile(r"^(?P<base>.+?)(?:\.(?P<num>\d+)|[-.](?P<date>\d{8}))?$")
_COMPRESSION = (".gz", ".bz2", ".xz", ".zst", ".lz", ".lzma")


def parse_log_rotations(entries: Iterable[Any], *, max_files: int = MAX_ITEMS) -> ArtifactReport:
    """Reconstruct rotation series from an inventory of log file names.

    Each entry is a name string or a mapping with ``name``/``path`` plus
    optional ``mtime`` and ``size``. Recognizes ``base``, ``base.N``,
    ``base-YYYYMMDD`` and ``base.YYYYMMDD`` with optional compression
    suffixes. Files are grouped by base and ordered newest first.
    """
    report = ArtifactReport()
    series: dict[str, list[dict[str, Any]]] = {}
    file_count = 0

    def add(entry: Any) -> None:
        nonlocal file_count
        if file_count >= max_files:
            _note(report.notes, f"file limit of {max_files} reached")
            return
        if isinstance(entry, str):
            name = entry
            path = None
            mtime = None
            size = None
        elif isinstance(entry, Mapping):
            name = str(entry.get("name") or entry.get("path") or "").strip()
            path = entry.get("path")
            mtime = entry.get("mtime") or entry.get("timestamp")
            size = entry.get("size")
        else:
            _note(report.notes, f"ignored unsupported entry {type(entry).__name__}")
            return
        name = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if not name:
            _note(report.notes, "ignored entry without a name")
            return
        compression = None
        for suffix in _COMPRESSION:
            if name.endswith(suffix):
                compression = suffix.lstrip(".")
                name = name[: -len(suffix)]
                break
        match = _ROTATION_RE.match(name)
        if match is None:
            _note(report.notes, f"unrecognised rotation name {name!r}")
            return
        base = match.group("base")
        number = match.group("num")
        date_text = match.group("date")
        date_epoch = None
        if date_text:
            try:
                date_epoch = datetime.strptime(date_text, "%Y%m%d").replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                _note(report.notes, f"invalid rotation date in {name!r}")
                return
        timestamp, epoch = _parse_timestamp(mtime)
        if epoch is None and date_epoch is not None:
            timestamp = datetime.fromtimestamp(date_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        generation = int(number) if number else 0
        record = {
            "name": str(entry if isinstance(entry, str) else entry.get("name") or entry.get("path")),
            "base": base,
            "generation": generation,
            "date": date_text,
            "compression": compression,
            "size": size if isinstance(size, (int, float)) else None,
            "timestamp": timestamp,
            "epoch": epoch,
        }
        if date_epoch is not None:
            record["date_epoch"] = date_epoch
        series.setdefault(base, []).append(record)
        file_count += 1

    for entry in entries:
        add(entry)

    for base, files in sorted(series.items()):
        def order(item: dict[str, Any]) -> float:
            # A single comparable key keeps dated and numbered generations in
            # the same series: mtime wins over the date in the name, then the
            # date wins over the generation, and with neither the active file
            # (generation 0) is the newest. Newest first => negate the key.
            if item.get("epoch") is not None:
                effective = float(item["epoch"])
            elif item.get("date_epoch") is not None:
                effective = float(item["date_epoch"])
            elif item["generation"] == 0:
                effective = float("inf")
            else:
                effective = -float(item["generation"])
            return -effective

        ordered = sorted(files, key=order)
        for index, item in enumerate(ordered):
            item["position"] = index
        report.items.append({
            "base": base,
            "files": ordered,
            "count": len(ordered),
            "compressed": sorted({item["compression"] for item in ordered if item["compression"]}),
        })
    _note(report.notes, "rotation order: mtime, then file-name date, then generation (active file is newest)")
    report.summary = {
        "series": len(report.items),
        "files": sum(item["count"] for item in report.items),
    }
    return report


# ---------------------------------------------------------------------------
# G-0177: udev metadata inventory


def parse_udev_inventory(data: str | bytes, *, max_devices: int = MAX_ITEMS) -> ArtifactReport:
    """Parse ``udevadm info --query=all`` style blocks into a device inventory."""
    report = ArtifactReport()
    current: dict[str, Any] = {}

    def flush() -> None:
        if not current:
            return
        if len(report.items) >= max_devices:
            _note(report.notes, f"device limit of {max_devices} reached")
            current.clear()
            return
        current.setdefault("path", None)
        current.setdefault("node", None)
        current.setdefault("properties", {})
        report.items.append(dict(current))
        current.clear()

    for number, line in _lines(_text(data, "udev inventory")):
        line = line.strip()
        if not line:
            flush()
            continue
        if len(line) < 3 or line[1] != ":":
            _note(report.notes, f"unrecognised udev line {number} ignored")
            continue
        kind, value = line[0], line[2:].strip()
        if kind == "P":
            if current:
                flush()
            current["path"] = value
        elif kind == "N":
            current["node"] = value
        elif kind == "E":
            if "=" in value:
                key, _, prop = value.partition("=")
                current.setdefault("properties", {})[key.strip()] = prop.strip()
            else:
                _note(report.notes, f"invalid udev property at line {number}")
        else:
            _note(report.notes, f"unknown udev record type {kind!r} at line {number}")
    flush()
    report.summary = {
        "devices": len(report.items),
        "by_subsystem": _count(str(item["properties"].get("SUBSYSTEM", "unknown")) for item in report.items),
        "by_devtype": _count(str(item["properties"].get("DEVTYPE", "unknown")) for item in report.items),
    }
    return report


# ---------------------------------------------------------------------------
# G-0178: NetworkManager vs systemd-networkd declarations


def parse_network_declarations(data: str | bytes, *, source: str = "auto") -> ArtifactReport:
    """Normalize keyfile / ``.network`` declarations into flat fields."""
    report = ArtifactReport()
    current_section = "general"
    fields: dict[str, str] = {}
    for number, line in _lines(_text(data, "network configuration")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            _note(report.notes, f"invalid declaration at line {number}")
            continue
        key, _, value = line.partition("=")
        name = f"{current_section}.{key.strip().lower()}"
        fields[name] = value.strip()
    fmt = source
    if source == "auto":
        fmt = "systemd-networkd" if any(k.startswith(("match.", "network.", "dhcp.")) for k in fields) else "networkmanager"
    report.items.append({"source": source, "format": fmt, "fields": fields})
    report.summary = {"format": fmt, "fields": len(fields)}
    return report


def compare_network_configs(networkmanager: str | bytes, networkd: str | bytes) -> ArtifactReport:
    """Compare declared settings from both managers at declaration level.

    This is a textual comparison, not a semantic equivalence proof: a
    ``method=auto`` keyfile entry and ``DHCP=yes`` networkd entry are
    reported under the same canonical field with different values.
    """
    nm = parse_network_declarations(networkmanager, source="networkmanager").items[0]["fields"]
    nd = parse_network_declarations(networkd, source="systemd-networkd").items[0]["fields"]

    def canonicalize(fields: Mapping[str, str]) -> dict[str, tuple[str, str]]:
        result: dict[str, tuple[str, str]] = {}
        for key, value in fields.items():
            leaf = key.rsplit(".", 1)[-1]
            name = NETWORK_FIELD_ALIASES.get(leaf, leaf)
            if name in result:
                continue
            result[name] = (key, value)
        return result

    left, right = canonicalize(nm), canonicalize(nd)
    report = ArtifactReport()
    for name in sorted(set(left) | set(right)):
        a = left.get(name)
        b = right.get(name)
        if a and b:
            status = "match" if a[1].lower() == b[1].lower() else "conflict"
        else:
            status = "only_networkmanager" if a else "only_networkd"
        report.items.append({
            "field": name,
            "status": status,
            "networkmanager": {"key": a[0], "value": a[1]} if a else None,
            "systemd_networkd": {"key": b[0], "value": b[1]} if b else None,
        })
    report.summary = {
        "fields": len(report.items),
        **_count(item["status"] for item in report.items),
    }
    return report


# ---------------------------------------------------------------------------
# G-0179 / G-0191: ip route, rule and interface snapshots


def parse_ip_routes(data: str | bytes) -> ArtifactReport:
    """Parse ``ip route`` output into normalized route records."""
    report = ArtifactReport()
    pair_keys = {"via", "dev", "proto", "scope", "src", "metric", "table", "type", "prefsrc"}
    flags = {"onlink", "permanent", "dynamic", "local", "broadcast", "anycast", "multicast", "throw", "unreachable", "blackhole", "prohibit"}
    for number, line in _lines(_text(data, "ip route output")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        words = line.split()
        record: dict[str, Any] = {"destination": words[0], "via": None, "dev": None, "scope": None}
        rest = words[1:]
        index = 0
        while index < len(rest):
            word = rest[index]
            if word in pair_keys and index + 1 < len(rest):
                record[word] = rest[index + 1]
                index += 2
            elif word in pair_keys:
                record[word] = None
                index += 1
            else:
                key = "type" if word in flags else "options"
                if key == "options":
                    record.setdefault(key, []).append(word)
                else:
                    record[key] = word
                index += 1
        if "metric" in record and record["metric"] is not None:
            try:
                record["metric"] = int(record["metric"])
            except ValueError:
                pass
        record.setdefault("options", [])
        record["line"] = number
        if record["destination"] in flags:
            record["type"] = record["destination"]
            record["destination"] = None
        report.items.append(record)
    report.summary = {"routes": len(report.items), "by_dev": _count(str(item["dev"]) for item in report.items)}
    return report


def parse_ip_rules(data: str | bytes) -> ArtifactReport:
    """Parse ``ip rule`` output into normalized policy-routing records."""
    report = ArtifactReport()
    for number, line in _lines(_text(data, "ip rule output")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        priority = None
        if ":" in line and line.split(":", 1)[0].strip().isdigit():
            priority_text, line = line.split(":", 1)
            priority = int(priority_text.strip())
        words = line.split()
        record: dict[str, Any] = {
            "priority": priority,
            "from": None,
            "to": None,
            "lookup": None,
            "fwmark": None,
            "action": None,
            "line": number,
        }
        index = 0
        while index < len(words):
            word = words[index]
            if word in ("from", "to", "lookup", "fwmark", "iif", "oif", "goto") and index + 1 < len(words):
                target = "action" if word == "goto" else word
                record[target] = words[index + 1]
                index += 2
            elif word in ("blackhole", "unreachable", "prohibit", "throw", "nat"):
                record["action"] = word
                index += 1
            else:
                index += 1
        report.items.append(record)
    report.summary = {"rules": len(report.items)}
    return report


def compare_ip_snapshots(first: Any, second: Any) -> ArtifactReport:
    """Compare two ``ip route``/``ip rule`` captures.

    Each capture is raw text or a mapping with ``routes`` and ``rules``
    fields. Differences are reported separately for each section.
    """
    def parse_both(value: Any) -> dict[str, list[dict[str, Any]]]:
        if isinstance(value, Mapping):
            routes = parse_ip_routes(value.get("routes") or "") if "routes" in value else ArtifactReport()
            rules = parse_ip_rules(value.get("rules") or "") if "rules" in value else ArtifactReport()
            return {"route": routes.items, "rule": rules.items}
        return {
            "route": parse_ip_routes(value).items,
            "rule": parse_ip_rules(value).items,
        }

    left, right = parse_both(first), parse_both(second)
    report = ArtifactReport()
    for section, keys in (("route", ("destination", "dev")), ("rule", ("priority", "from"))):
        diff = compare_snapshot_items(left[section], right[section], keys=keys)
        for item in diff.items:
            report.items.append({"section": section, **item})
    report.summary = {
        "before": {section: len(left[section]) for section in left},
        "after": {section: len(right[section]) for section in right},
        "added": sum(1 for item in report.items if item["status"] == "added"),
        "removed": sum(1 for item in report.items if item["status"] == "removed"),
        "changed": sum(1 for item in report.items if item["status"] == "changed"),
    }
    return report


def parse_ip_interfaces(data: str | bytes) -> ArtifactReport:
    """Parse ``ip -br addr``, ``ip -br link`` or ``ip link`` output."""
    report = ArtifactReport()
    by_name: dict[str, dict[str, Any]] = {}
    for number, line in _lines(_text(data, "interface inventory")):
        line = line.strip()
        if not line:
            continue
        match = re.match(r"^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<([^>]*)>\s+(.*)$", line)
        if match:
            name, flags, rest = match.group(1).strip(), match.group(2), match.group(3)
            state_match = re.search(r"\bstate\s+(\S+)", rest)
            mtu_match = re.search(r"\bmtu\s+(\d+)", rest)
            mac_match = re.search(r"link/ether\s+([0-9a-fA-F:]+)", rest)
            record = by_name.setdefault(name, {"name": name, "state": None, "addresses": [], "mac": None, "mtu": None, "flags": []})
            record["flags"] = sorted(flag for flag in flags.split(",") if flag)
            if state_match:
                record["state"] = state_match.group(1)
            if mtu_match:
                record["mtu"] = int(mtu_match.group(1))
            if mac_match:
                record["mac"] = mac_match.group(1).lower()
            for address in re.findall(r"\binet6?\s+([0-9a-fA-F:.]+/\d+)", rest):
                if address not in record["addresses"]:
                    record["addresses"].append(address)
            continue
        words = line.split()
        if len(words) >= 2 and not words[0][0].isdigit():
            name, state = words[0], words[1]
            record = by_name.setdefault(name, {"name": name, "state": state, "addresses": [], "mac": None, "mtu": None, "flags": []})
            record["state"] = state
            record["flags"] = [word.strip("<>") for word in words if word.startswith("<") and word.endswith(">")]
            if len(words) > 2 and re.match(r"^[0-9a-fA-F:]{17}$", words[2]):
                record["mac"] = words[2].lower()
            for address in words[2:]:
                if re.match(r"^[0-9a-fA-F:.]+/\d+$", address) and address not in record["addresses"]:
                    record["addresses"].append(address)
        else:
            _note(report.notes, f"unrecognised interface line {number}")
    report.items = [by_name[name] for name in sorted(by_name)]
    report.summary = {
        "interfaces": len(report.items),
        "by_state": _count(str(item["state"]) for item in report.items),
    }
    return report


def compare_interface_snapshots(first: Any, second: Any) -> ArtifactReport:
    """Diff two interface inventories, field by field."""
    left = first.items if isinstance(first, ArtifactReport) else parse_ip_interfaces(first).items
    right = second.items if isinstance(second, ArtifactReport) else parse_ip_interfaces(second).items
    return compare_snapshot_items(left, right, keys=("name",))


# ---------------------------------------------------------------------------
# G-0180 / G-0181 / G-0182: firewall declarations


def parse_nftables_ruleset(data: str | bytes, *, max_rules: int = MAX_ITEMS) -> ArtifactReport:
    """Parse ``nft list ruleset`` output into tables, chains and rules."""
    report = ArtifactReport()
    tables: list[dict[str, Any]] = []
    current_table: dict[str, Any] | None = None
    current_chain: dict[str, Any] | None = None
    depth = 0
    in_set = False
    rule_count = 0
    for number, line in _lines(_text(data, "nftables ruleset")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        if line.startswith("table "):
            match = re.match(r"^table\s+(\S+)\s+(\S+)\s*\{", line)
            if match:
                current_table = {"family": match.group(1), "name": match.group(2), "chains": [], "sets": []}
                tables.append(current_table)
                current_chain = None
                depth = 1
            continue
        if line.startswith("chain "):
            match = re.match(r"^chain\s+(\S+)\s*\{", line)
            if match and current_table:
                current_chain = {"name": match.group(1), "type": None, "hook": None, "priority": None, "policy": None, "rules": []}
                current_table["chains"].append(current_chain)
                depth = 2
            continue
        if line.startswith("set "):
            if current_table:
                match = re.match(r"^set\s+(\S+)", line)
                if match:
                    current_table["sets"].append({"name": match.group(1), "declaration": line.rstrip("{").strip()})
                    depth = 2
                    in_set = True
            continue
        if line.rstrip(";").strip() == "}":
            depth -= 1
            if depth <= 1:
                current_chain = None
                in_set = False
            if depth <= 0:
                current_table = None
            continue
        if in_set:
            continue
        if current_chain and (line.startswith("type ") or line.startswith("policy ")):
            for key in ("type", "hook", "priority", "policy"):
                match = re.search(rf"\b{key}\s+([^;\s]+)", line)
                if match:
                    current_chain[key] = match.group(1)
            continue
        if current_chain:
            if rule_count >= max_rules:
                _note(report.notes, f"rule limit of {max_rules} reached")
                continue
            statement = line.rstrip(";").strip()
            if statement:
                current_chain["rules"].append(statement)
                rule_count += 1
            continue
        _note(report.notes, f"declaration outside a chain at line {number} ignored")
    report.items = tables
    report.summary = {
        "tables": len(tables),
        "chains": sum(len(table["chains"]) for table in tables),
        "rules": rule_count,
    }
    return report


def parse_iptables_save(data: str | bytes, *, max_rules: int = MAX_ITEMS) -> ArtifactReport:
    """Parse ``iptables-save`` text read-only (no iptables invocation)."""
    report = ArtifactReport()
    tables: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    rule_count = 0
    for number, line in _lines(_text(data, "iptables-save output")):
        line = line.strip()
        if not line or line.startswith("#") or line in ("COMMIT", "-F", "-X"):
            continue
        if line.startswith("*"):
            current = tables.setdefault(line[1:].strip(), {"name": line[1:].strip(), "chains": {}})
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if current and parts:
                current["chains"].setdefault(parts[0], {"policy": parts[1] if len(parts) > 1 else None, "counters": parts[2] if len(parts) > 2 else None, "rules": []})
            continue
        words = line.split()
        if not words:
            continue
        if words[0] in ("-A", "-I") and len(words) >= 2 and current:
            if rule_count >= max_rules:
                _note(report.notes, f"rule limit of {max_rules} reached")
                continue
            chain = words[1]
            current["chains"].setdefault(chain, {"policy": None, "counters": None, "rules": []})["rules"].append(" ".join(words[2:]))
            rule_count += 1
        elif words[0] == "-P" and len(words) >= 3 and current:
            current["chains"].setdefault(words[1], {"policy": words[2], "counters": None, "rules": []})["policy"] = words[2]
        elif words[0] in ("-N", "-F") and len(words) >= 2 and current:
            current["chains"].setdefault(words[1], {"policy": None, "counters": None, "rules": []})
        else:
            _note(report.notes, f"unsupported iptables directive at line {number}")
    report.items = [tables[name] for name in sorted(tables)]
    report.summary = {
        "tables": len(report.items),
        "chains": sum(len(table["chains"]) for table in report.items),
        "rules": rule_count,
    }
    return report


_PF_TABLE_RE = re.compile(r"^table\s+<([^>]+)>(.*)$")
_PF_RULE_VERBS = ("pass", "block", "scrub", "nat", "rdr", "binat", "anchor")


def parse_pf_config(data: str | bytes, *, max_rules: int = MAX_ITEMS) -> ArtifactReport:
    """Parse exported ``pf.conf`` / ``pfctl -sr`` text into declarations."""
    report = ArtifactReport()
    rules: list[dict[str, Any]] = []
    tables: list[dict[str, Any]] = []
    settings: dict[str, str] = {}
    for number, line in _lines(_text(data, "pf configuration")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        table_match = _PF_TABLE_RE.match(line)
        if table_match:
            tables.append({"name": table_match.group(1), "declaration": table_match.group(2).strip()})
            continue
        if line.startswith("set "):
            parts = line[4:].split(None, 1)
            if len(parts) == 2:
                settings[parts[0]] = parts[1].strip()
            continue
        if line.split(None, 1)[0] in _PF_RULE_VERBS:
            if len(rules) >= max_rules:
                _note(report.notes, f"rule limit of {max_rules} reached")
                continue
            words = line.split()
            record: dict[str, Any] = {
                "action": words[0],
                "direction": None,
                "interface": None,
                "family": None,
                "protocol": None,
                "source": None,
                "destination": None,
                "port": None,
                "line": number,
            }
            index = 1
            while index < len(words):
                word = words[index]
                if word in ("in", "out") and record["direction"] is None:
                    record["direction"] = word
                elif word in ("on", "from", "to", "port", "proto") and index + 1 < len(words):
                    target = {"on": "interface", "from": "source", "to": "destination", "port": "port", "proto": "protocol"}[word]
                    record[target] = words[index + 1]
                    index += 1
                elif word in ("inet", "inet6"):
                    record["family"] = word
                index += 1
            rules.append(record)
            continue
        _note(report.notes, f"unrecognised pf line {number}")
    report.items = [{"kind": "rules", "entries": rules}, {"kind": "tables", "entries": tables}, {"kind": "settings", "entries": settings}]
    report.summary = {"rules": len(rules), "tables": len(tables), "settings": len(settings), "by_action": _count(rule["action"] for rule in rules)}
    return report


# ---------------------------------------------------------------------------
# G-0183 / G-0184 / G-0185 / G-0186: kernel and sysctl artifacts


def parse_kernel_modules(data: str | bytes, *, max_modules: int = MAX_ITEMS) -> ArtifactReport:
    """Parse ``lsmod`` or ``/proc/modules`` text into a module inventory."""
    report = ArtifactReport()
    proc_re = re.compile(r"^(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(0x[0-9a-fA-F]+)")
    for number, line in _lines(_text(data, "kernel module inventory")):
        line = line.strip()
        if not line or line.lower().startswith("module") or line.startswith("#"):
            continue
        if len(report.items) >= max_modules:
            _note(report.notes, f"module limit of {max_modules} reached")
            break
        match = proc_re.match(line)
        if match:
            name, size, refs, deps, state, address = match.groups()
            report.items.append({
                "name": name,
                "size": int(size),
                "refcount": int(refs),
                "dependencies": [] if deps == "-" else deps.split(","),
                "state": state,
                "address": address,
                "source": "proc_modules",
            })
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
            report.items.append({
                "name": parts[0],
                "size": int(parts[1]),
                "refcount": int(parts[2]),
                "dependencies": [dep for dep in re.split(r"[,\s]+", " ".join(parts[3:])) if dep] if len(parts) > 3 else [],
                "state": None,
                "address": None,
                "source": "lsmod",
            })
        else:
            _note(report.notes, f"unrecognised module line {number}")
    report.summary = {
        "modules": len(report.items),
        "total_size": sum(item["size"] for item in report.items),
    }
    return report


def parse_kernel_cmdline(data: str | bytes) -> ArtifactReport:
    """Parse a saved kernel command line into key/value and flag fields."""
    report = ArtifactReport()
    text = " ".join(_text(data, "kernel command line").splitlines())
    for token in text.split():
        if "=" in token:
            key, _, value = token.partition("=")
            report.items.append({"key": key, "value": value.strip("\"'"), "flag": False})
        else:
            report.items.append({"key": token, "value": None, "flag": True})
    report.summary = {"parameters": len(report.items)}
    return report


def compare_kernel_cmdlines(first: str | bytes, second: str | bytes) -> ArtifactReport:
    """Compare two saved kernel command lines parameter by parameter."""
    def as_map(data: str | bytes) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for item in parse_kernel_cmdline(data).items:
            result[item["key"]] = None if item["flag"] else item["value"]
        return result

    left, right = as_map(first), as_map(second)
    report = ArtifactReport()
    for key in sorted(set(left) | set(right)):
        if key not in left:
            status, before, after = "added", None, right[key]
        elif key not in right:
            status, before, after = "removed", left[key], None
        elif left[key] == right[key]:
            status, before, after = "match", left[key], right[key]
        else:
            status, before, after = "changed", left[key], right[key]
        report.items.append({"key": key, "status": status, "before": before, "after": after})
    report.summary = {**_count(item["status"] for item in report.items)}
    return report


def parse_sysctl_config(data: str | bytes) -> ArtifactReport:
    """Parse ``sysctl.conf`` text (``key = value`` or ``key value``)."""
    report = ArtifactReport()
    values: dict[str, str] = {}
    for number, line in _lines(_text(data, "sysctl configuration")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        if "=" in line:
            key, _, value = line.partition("=")
        else:
            parts = line.split(None, 1)
            if len(parts) != 2:
                _note(report.notes, f"invalid sysctl line {number}")
                continue
            key, value = parts
        name = key.strip()
        if not name:
            _note(report.notes, f"empty sysctl key at line {number}")
            continue
        values[name] = value.strip()
    report.items = [{"key": key, "value": values[key]} for key in sorted(values)]
    report.summary = {"parameters": len(values)}
    return report


def check_sysctl_baseline(
    data: str | bytes,
    baseline: Mapping[str, Any] | None = None,
) -> ArtifactReport:
    """Report sysctl values that differ from a caller-chosen baseline."""
    values = {item["key"]: item["value"] for item in parse_sysctl_config(data).items}
    report = ArtifactReport()
    if baseline is None:
        _note(report.notes, "no baseline supplied; returning parsed values only")
        baseline = {}
    for key in sorted(set(values) | set(baseline)):
        current = values.get(key)
        expected = baseline.get(key)
        expected_text = None if expected is None else str(expected).lower() if isinstance(expected, bool) else str(expected)
        if key not in values:
            status = "missing"
        elif key not in baseline:
            status = "unspecified"
        elif str(current) == expected_text:
            status = "match"
        else:
            status = "deviation"
        report.items.append({"key": key, "status": status, "current": current, "expected": expected_text})
    report.summary = {"parameters": len(values), **_count(item["status"] for item in report.items)}
    return report


_DMESG_UPTIME_RE = re.compile(r"^\[\s*(\d+\.\d+)\]\s*(.*)$")
_DMESG_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s*(.*)$")


def parse_dmesg(data: str | bytes, *, max_lines: int = MAX_ITEMS) -> ArtifactReport:
    """Parse preserved ``dmesg`` text with uptime or ISO timestamps."""
    report = ArtifactReport()
    for number, line in _lines(_text(data, "dmesg log")):
        if len(report.items) >= max_lines:
            _note(report.notes, f"line limit of {max_lines} reached")
            break
        raw = line.strip()
        if not raw:
            continue
        uptime = None
        timestamp = None
        message = raw
        match = _DMESG_UPTIME_RE.match(message)
        if match:
            uptime = float(match.group(1))
            message = match.group(2)
        else:
            match = _DMESG_ISO_RE.match(message)
            if match:
                timestamp, message = match.group(1), match.group(2)
                if message.startswith("kernel:"):
                    message = message[len("kernel:"):].strip()
        tag = None
        tag_match = re.match(r"^<(\d)>", message)
        if tag_match:
            message = message[tag_match.end():].strip()
        bracket = re.match(r"^\[([^\]]+)\]\s*(.*)$", message)
        if bracket:
            tag, message = bracket.group(1), bracket.group(2)
        lowered = message.lower()
        if any(word in lowered for word in ("panic", "oops", "bug:", "fatal", "out of memory")):
            level = "error"
        elif any(word in lowered for word in ("warn", "error", "fail", "denied", "reset")):
            level = "warning"
        else:
            level = "info"
        report.items.append({
            "line": number,
            "uptime": uptime,
            "timestamp": timestamp,
            "tag": tag,
            "level": level,
            "message": message,
        })
    report.summary = {
        "events": len(report.items),
        "by_level": _count(item["level"] for item in report.items),
        "by_tag": _count(str(item["tag"]) for item in report.items),
    }
    return report


# ---------------------------------------------------------------------------
# G-0187 / G-0188 / G-0189: crash and core metadata (never executed)


def classify_core_dump(data: Any, name: str | None = None) -> str:
    """Classify dump bytes/name without loading or executing anything."""
    header = b""
    if isinstance(data, (bytes, bytearray, memoryview)):
        header = bytes(data)[:8]
    if header[:4] == b"\x7fELF":
        return "elf_core" if bytes(data)[16:18] in (b"\x04\x00", b"\x04\x80") else "elf_other"
    for label, magic in CRASH_DUMP_MAGICS.items():
        if magic != b"\x7fELF" and header.startswith(magic):
            return f"compressed_{label}"
    lowered = (name or "").lower()
    if lowered == "vmcore" or lowered.startswith(("core.", "core-")) or lowered.endswith(".core") or lowered == "core":
        return "name_candidate"
    return "unknown"


def build_crash_debug_plan(
    dump: Any,
    *,
    debugger: str | None = None,
    label: str | None = None,
) -> ArtifactReport:
    """Describe a *future* external-debugger step; execute nothing.

    ``dump`` is bytes-like data or a mapping with ``data``/``size``/
    ``sha256``/``name``. The returned plan contains a tokenized argv
    template with a placeholder for a working copy; the caller's debugger
    identifier is validated as a plain token and is never passed to a
    shell.
    """
    data = None
    size = None
    digest = None
    name = label
    if isinstance(dump, Mapping):
        name = label or dump.get("name")
        raw = dump.get("data")
        data = raw if isinstance(raw, (bytes, bytearray, memoryview)) else None
        size = dump.get("size") if isinstance(dump.get("size"), int) else None
        digest = dump.get("sha256")
    elif isinstance(dump, (bytes, bytearray, memoryview)):
        data = bytes(dump)
    else:
        raise TypeError("dump must be bytes-like data or a mapping of metadata")
    if data is not None:
        size = len(data)
        digest = hashlib.sha256(data).hexdigest()
    header = bytes(data)[:8] if data is not None else b""
    if header[:4] == b"\x7fELF":
        fmt = classify_core_dump(data, name)
    else:
        fmt = "unknown"
        for label, magic in CRASH_DUMP_MAGICS.items():
            if header.startswith(magic):
                fmt = f"container_{label}"
                break
    notes: list[str] = []
    safe_debugger = None
    if debugger:
        if re.fullmatch(r"[A-Za-z0-9_./-]+", debugger):
            safe_debugger = debugger
        else:
            notes.append("debugger identifier rejected: only plain tokens are accepted")
    plan = {
        "label": name,
        "format": fmt,
        "size": size,
        "sha256": digest,
        "debugger": safe_debugger,
        "argv_template": ([safe_debugger, "--batch", "-c", "<operator-macro>", "<working-copy>"] if safe_debugger else []),
        "executed": False,
        "requires_operator_review": True,
        "notes": notes,
    }
    _note(notes, "no command executed; analyze only a working copy under operator control")
    report = ArtifactReport(items=[plan], notes=notes)
    report.summary = {"format": fmt, "debugger": safe_debugger, "executed": False}
    return report


def inspect_core_dumps(entries: Iterable[Any], *, max_dumps: int = MAX_ITEMS) -> ArtifactReport:
    """Inventory core dump metadata from caller-supplied records.

    No dump is executed, loaded as a module or opened from a path. ``data``,
    when present, is used only for magic detection and hashing.
    """
    report = ArtifactReport()
    for entry in entries:
        if len(report.items) >= max_dumps:
            _note(report.notes, f"dump limit of {max_dumps} reached")
            break
        if isinstance(entry, (bytes, bytearray, memoryview)):
            entry = {"data": entry}
        if not isinstance(entry, Mapping):
            _note(report.notes, f"ignored unsupported dump entry {type(entry).__name__}")
            continue
        name = entry.get("name") or entry.get("path")
        raw = entry.get("data")
        data = raw if isinstance(raw, (bytes, bytearray, memoryview)) else None
        classification = classify_core_dump(data, str(name) if name else None)
        digest = hashlib.sha256(bytes(data)).hexdigest() if data is not None else None
        report.items.append({
            "name": name,
            "classification": classification,
            "size": len(bytes(data)) if data is not None else entry.get("size"),
            "sha256": digest,
            "executed": False,
            "loaded": False,
        })
    report.summary = {
        "dumps": len(report.items),
        "by_classification": _count(str(item["classification"]) for item in report.items),
        "executed": 0,
    }
    report.notes.append("no dump was executed or loaded; paths are labels only")
    return report


def parse_coredumpctl_info(data: str | bytes, packages: Any = None) -> ArtifactReport:
    """Parse exported coredumpctl JSON/info text and relate to packages.

    Person/home fields are ignored; only executable basename, signal and
    package relationship are kept. ``packages`` may be a mapping or an
    iterable of mappings with ``name``/``version``.
    """
    text = _text(data, "coredumpctl export")
    records: list[dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith(("[", "{")):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError:
            _note_records = ["invalid coredumpctl JSON"]
        else:
            records = loaded if isinstance(loaded, list) else [loaded]
            _note_records = []
    else:
        _note_records = []
        block: dict[str, str] = {}
        for line in stripped.splitlines() + [""]:
            if not line.strip():
                if block:
                    records.append(block)
                    block = {}
                continue
            if ":" in line:
                key, _, value = line.partition(":")
                block[key.strip().lower()] = value.strip()
    package_map: dict[str, str] = {}
    if isinstance(packages, Mapping):
        package_map = {str(k): str(v) for k, v in packages.items()}
    elif packages is not None:
        for item in packages:
            if isinstance(item, Mapping) and item.get("name"):
                package_map[str(item["name"])] = str(item.get("version", ""))

    report = ArtifactReport(notes=list(_note_records))
    for record in records:
        if not isinstance(record, Mapping):
            _note(report.notes, "ignored non-object coredump record")
            continue
        exe = str(record.get("exe") or record.get("Exe") or "")
        basename = exe.rsplit("/", 1)[-1] if exe else None
        signal = record.get("signal") or record.get("Signal")
        timestamp, _ = _parse_timestamp(record.get("timestamp") or record.get("Timestamp"))
        core = record.get("core_file") or record.get("Core file") or record.get("core file")
        matched = None
        for name, version in package_map.items():
            if basename and (basename == name or basename.startswith(name + "-")):
                matched = {"name": name, "version": version}
                break
        report.items.append({
            "exe": basename,
            "signal": str(signal) if signal is not None else None,
            "timestamp": timestamp,
            "has_core_file": bool(core),
            "package": matched,
        })
    report.summary = {
        "coredumps": len(report.items),
        "by_signal": _count(str(item["signal"]) for item in report.items),
        "packages_matched": sum(1 for item in report.items if item["package"]),
    }
    return report


# ---------------------------------------------------------------------------
# G-0190: imported service logs


def parse_service_logs(data: str | bytes, *, max_events: int = MAX_ITEMS) -> ArtifactReport:
    """Classify OpenSSH, OpenVPN and WireGuard log lines offline.

    Account-like tokens in the original message are redacted before the
    sample is stored, so the output contains no person identifiers.
    """
    report = ArtifactReport()
    for number, line in _lines(_text(data, "service logs")):
        if len(report.items) >= max_events:
            _note(report.notes, f"event limit of {max_events} reached")
            break
        lowered = line.lower()
        service = None
        if "sshd" in lowered or "openssh" in lowered:
            service = "openssh"
        elif "openvpn" in lowered:
            service = "openvpn"
        elif "wireguard" in lowered or "wg-quick" in lowered:
            service = "wireguard"
        if service is None:
            continue
        event = "other"
        detail = None
        for pattern, kind in SERVICE_LOG_PATTERNS[service]:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                event = kind
                if match.lastindex:
                    detail = match.group(1)
                break
        if event == "other":
            _note(report.notes, f"unclassified {service} line {number}")
        report.items.append({
            "line": number,
            "service": service,
            "event": event,
            "detail": detail,
            "sample": _redact_principals(line.strip())[:500],
        })
    report.summary = {
        "events": len(report.items),
        "by_service": _count(item["service"] for item in report.items),
        "by_event": _count(item["event"] for item in report.items),
    }
    return report


# ---------------------------------------------------------------------------
# G-0192: DNS resolver declarations


def parse_dns_resolver_config(data: str | bytes, *, source: str = "resolv.conf") -> ArtifactReport:
    """Parse resolv.conf, systemd-resolved and dnsmasq declarations."""
    report = ArtifactReport()
    nameservers: list[str] = []
    domains: list[str] = []
    options: list[str] = []
    features: dict[str, str] = {}
    section = "global"
    for number, line in _lines(_text(data, "resolver configuration")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        raw_key, separator, value = line.partition("=")
        if not separator:
            parts = line.split(None, 1)
            raw_key, value = parts[0], (parts[1] if len(parts) > 1 else "")
        key = raw_key.strip().lower()
        value = value.strip()
        if key in ("nameserver", "dns", "fallbackdns", "server") and value:
            for token in value.split():
                if token not in nameservers:
                    nameservers.append(token)
        elif key in ("search", "domain", "domains") and value:
            for token in value.split():
                if token not in domains:
                    domains.append(token)
        elif key in ("options", "sortlist") and value:
            options.append(f"{key}={value}" if key == "sortlist" else value)
        elif key in ("dnsservername", "dnstls", "dnsobjet", "dnssect", "dnsstublistener") or key.startswith("dns"):
            features[f"{section}.{raw_key.strip()}"] = value
        else:
            _note(report.notes, f"unknown resolver directive at line {number}")
    report.items.append({
        "source": source,
        "nameservers": nameservers,
        "search_domains": domains,
        "options": options,
        "features": features,
    })
    report.summary = {"sources": 1, "nameservers": len(nameservers), "search_domains": len(domains)}
    return report


def compare_resolver_snapshots(first: Any, second: Any) -> ArtifactReport:
    """Compare two resolver configurations (raw text or parsed reports)."""
    def items(value: Any) -> list[dict[str, Any]]:
        if isinstance(value, ArtifactReport):
            return value.items
        if isinstance(value, Mapping):
            return [item for item in value.get("resolvers", [])]
        return parse_dns_resolver_config(value).items

    return compare_snapshot_items(items(first), items(second), keys=("source",))


# ---------------------------------------------------------------------------
# G-0193 / G-0194: PAM and sudoers declarations


def parse_pam_config(data: str | bytes) -> ArtifactReport:
    """Parse declared PAM rules without evaluating or invoking PAM."""
    report = ArtifactReport()
    for number, line in _lines(_text(data, "PAM configuration")):
        line = _strip_comment(line).strip()
        if not line:
            continue
        if line.startswith("@include") or line.startswith("include "):
            parts = line.split(None, 1)
            report.items.append({"kind": "include", "line": number, "path": parts[1] if len(parts) > 1 else None})
            continue
        words = line.split()
        if len(words) < 3:
            _note(report.notes, f"invalid PAM rule at line {number}")
            continue
        control = words[1]
        module_index = 2
        if control.startswith("["):
            while module_index < len(words) and not control.endswith("]"):
                control += " " + words[module_index]
                module_index += 1
        if module_index >= len(words):
            _note(report.notes, f"invalid PAM rule at line {number}")
            continue
        report.items.append({
            "kind": "rule",
            "line": number,
            "type": words[0].lstrip("-"),
            "control": control,
            "module": words[module_index],
            "optional": words[0].startswith("-"),
        })
    report.summary = {
        "rules": sum(1 for item in report.items if item["kind"] == "rule"),
        "includes": sum(1 for item in report.items if item["kind"] == "include"),
    }
    return report


def check_pam_baseline(data: str | bytes, baseline: Mapping[str, str]) -> ArtifactReport:
    """Compare declared PAM controls against a caller-chosen baseline.

    Baseline keys use ``<type>:<module>``; no PAM stack is evaluated.
    """
    rules = {f"{item['type']}:{item['module']}": item for item in parse_pam_config(data).items if item["kind"] == "rule"}
    report = ArtifactReport()
    for key in sorted(set(rules) | set(baseline)):
        rule = rules.get(key)
        expected = baseline.get(key)
        if rule is None:
            status = "missing"
        elif key not in baseline:
            status = "unspecified"
        elif rule["control"] == expected:
            status = "match"
        else:
            status = "deviation"
        report.items.append({
            "key": key,
            "status": status,
            "control": rule["control"] if rule else None,
            "expected": expected,
        })
    report.summary = {"rules": len(rules), **_count(item["status"] for item in report.items)}
    return report


_SUDOERS_INCLUDE_RE = re.compile(r"^(?:#|@)(include|includedir)\s+(.+)$")
_SUDOERS_ALIAS_RE = re.compile(r"^(User|Host|Cmnd|Runas)_Alias\s+(\S+)\s*=")


def parse_sudoers_text(data: str | bytes, *, source: str | None = None) -> ArtifactReport:
    """Map sudoers declarations without evaluating any permission."""
    report = ArtifactReport()
    aliases: list[dict[str, Any]] = []
    includes: list[dict[str, Any]] = []
    defaults: list[str] = []
    rule_count = 0
    for number, line in _lines(_text(data, "sudoers configuration")):
        raw = line.strip()
        # sudoers uses "#include"/"#includedir" as directives, not comments.
        include_match = _SUDOERS_INCLUDE_RE.match(raw)
        line = _strip_comment(line).strip()
        if not line and not include_match:
            continue
        if include_match:
            includes.append({"kind": include_match.group(1), "path": include_match.group(2).strip(), "line": number})
            continue
        alias_match = _SUDOERS_ALIAS_RE.match(line)
        if alias_match:
            aliases.append({"kind": alias_match.group(1), "name": alias_match.group(2), "line": number})
            continue
        if line.startswith("Defaults"):
            # Defaults may be scoped as Defaults@host, Defaults:user,
            # Defaults!command or Defaults>runas. Those selectors are
            # principals/commands: count them, but never reproduce them.
            tail = line[len("Defaults"):].replace("=", " ").split()
            selectors = [token for token in tail if token.startswith(("@", ":", "!", ">"))]
            if selectors:
                _note(report.notes, f"line {number}: Defaults selector redacted; no principal or command retained")
            defaults.extend(option.strip(":") for option in tail if not option.startswith(("@", ":", "!", ">")))
            continue
        rule_count += 1
    report.items.append({
        "source": source,
        "includes": includes,
        "aliases": aliases,
        "defaults": sorted(set(defaults)),
        "rules_count": rule_count,
    })
    report.summary = {
        "includes": len(includes),
        "aliases": len(aliases),
        "rules": rule_count,
    }
    return report


def map_sudoers(files: Mapping[str, str | bytes]) -> ArtifactReport:
    """Resolve the sudoers include graph from collected file copies.

    Principals and commands inside rules are intentionally not reproduced;
    only include relationships, alias names and counts are reported.
    """
    report = ArtifactReport()
    parsed: dict[str, dict[str, Any]] = {}
    for path, content in files.items():
        item = parse_sudoers_text(content, source=str(path)).items[0]
        parsed[str(path)] = item
        report.items.append(item)
    names = {path.rsplit("/", 1)[-1]: path for path in parsed}
    edges: list[dict[str, Any]] = []
    for path, item in parsed.items():
        for include in item["includes"]:
            target = names.get(include["path"].rsplit("/", 1)[-1])
            edges.append({
                "source": path,
                "target": include["path"],
                "resolved": target,
                "kind": include["kind"],
            })
    graph: dict[str, list[str]] = {path: [] for path in parsed}
    for edge in edges:
        if edge["resolved"]:
            graph[edge["source"]].append(edge["resolved"])
    visiting: set[str] = set()
    visited: set[str] = set()
    cycles: list[list[str]] = []

    def visit(node: str, stack: list[str]) -> None:
        if node in visiting:
            cycles.append(stack[stack.index(node):] + [node])
            return
        if node in visited:
            return
        visiting.add(node)
        for child in graph.get(node, []):
            visit(child, stack + [node])
        visiting.discard(node)
        visited.add(node)

    for node in graph:
        visit(node, [])
    report.summary = {
        "files": len(parsed),
        "includes": len(edges),
        "unresolved": sum(1 for edge in edges if not edge["resolved"]),
        "cycles": cycles,
    }
    return report


# ---------------------------------------------------------------------------
# G-0195 / G-0196 / G-0197: metadata, ACLs and xattrs


def find_setid_files(entries: Iterable[Any]) -> ArtifactReport:
    """Find setuid/setgid files in a metadata inventory (no filesystem I/O)."""
    report = ArtifactReport()
    for entry in entries:
        if isinstance(entry, str):
            parts = entry.split()
            if len(parts) < 2:
                _note(report.notes, f"incomplete metadata entry {entry!r}")
                continue
            mode, path = parts[0], " ".join(parts[1:])
            size = None
        elif isinstance(entry, Mapping):
            path = entry.get("path") or entry.get("name")
            mode = entry.get("mode")
            size = entry.get("size")
        else:
            _note(report.notes, f"ignored unsupported metadata entry {type(entry).__name__}")
            continue
        if not path or mode is None:
            _note(report.notes, "ignored metadata entry without path or mode")
            continue
        setuid = setgid = False
        if isinstance(mode, int) and not isinstance(mode, bool):
            setuid, setgid = bool(mode & 0o4000), bool(mode & 0o2000)
        else:
            text = str(mode)
            if re.fullmatch(r"[0-7]{3,4}", text):
                value = int(text, 8)
                setuid, setgid = bool(value & 0o4000), bool(value & 0o2000)
            elif len(text) >= 7:
                setuid = text[3] in ("s", "S")
                setgid = text[6] in ("s", "S")
        if setuid or setgid:
            report.items.append({
                "path": path,
                "mode": str(mode),
                "size": size if isinstance(size, (int, float)) else None,
                "setuid": setuid,
                "setgid": setgid,
                "kind": "both" if setuid and setgid else "setuid" if setuid else "setgid",
            })
    report.summary = {
        "setid_files": len(report.items),
        "by_kind": _count(item["kind"] for item in report.items),
    }
    return report


def parse_posix_acl(data: str | bytes) -> ArtifactReport:
    """Parse ``getfacl`` text into per-path ACL records."""
    report = ArtifactReport()
    current: dict[str, Any] | None = None

    def flush() -> None:
        nonlocal current
        if current and current["entries"]:
            report.items.append(current)
        current = None

    for number, line in _lines(_text(data, "POSIX ACL export")):
        line = line.strip()
        if not line or line.startswith("#") and not line.startswith("# file:"):
            continue
        if line.startswith("# file:"):
            flush()
            current = {"path": line[len("# file:"):].strip(), "owner": None, "group": None, "entries": []}
            continue
        if current is None:
            _note(report.notes, f"ACL entry outside a file block at line {number}")
            continue
        if line.startswith("# owner:"):
            current["owner"] = line[len("# owner:"):].strip()
        elif line.startswith("# group:"):
            current["group"] = line[len("# group:"):].strip()
        elif ":" in line:
            default = line.startswith("default:")
            text = line[len("default:"):] if default else line
            kind, _, rest = text.partition(":")
            qualifier, _, permissions = rest.partition(":")
            current["entries"].append({
                "type": kind.strip(),
                "qualifier": qualifier.strip() or None,
                "permissions": permissions.strip(),
                "default": default,
            })
    flush()
    report.summary = {"paths": len(report.items)}
    return report


def compare_directory_snapshots(first: Any, second: Any) -> ArtifactReport:
    """Compare POSIX modes/owners/ACLs between two directory snapshots.

    Inputs are mappings of path to metadata (``mode``, ``owner``,
    ``group``, ``acl`` list) or parsed ``getfacl`` reports.
    """
    def normalize(value: Any) -> dict[str, dict[str, Any]]:
        if isinstance(value, ArtifactReport):
            return {
                item["path"]: {
                    "mode": None,
                    "owner": item.get("owner"),
                    "group": item.get("group"),
                    "acl": item.get("entries", []),
                }
                for item in value.items
            }
        if isinstance(value, Mapping):
            result: dict[str, dict[str, Any]] = {}
            for path, meta in value.items():
                if not isinstance(meta, Mapping):
                    result[str(path)] = {"mode": str(meta), "owner": None, "group": None, "acl": []}
                    continue
                result[str(path)] = {
                    "mode": str(meta.get("mode")) if meta.get("mode") is not None else None,
                    "owner": meta.get("owner"),
                    "group": meta.get("group"),
                    "acl": list(meta.get("acl") or []),
                }
            return result
        raise TypeError("directory snapshots must be mappings or ArtifactReport objects")

    before, after = normalize(first), normalize(second)
    report = ArtifactReport()
    for path in sorted(set(before) | set(after)):
        left, right = before.get(path), after.get(path)
        if left is None:
            report.items.append({"path": path, "status": "added", "changes": {}})
        elif right is None:
            report.items.append({"path": path, "status": "removed", "changes": {}})
        else:
            changes = {}
            for field_name in ("mode", "owner", "group", "acl"):
                if left[field_name] != right[field_name]:
                    changes[field_name] = {"before": left[field_name], "after": right[field_name]}
            if changes:
                report.items.append({"path": path, "status": "changed", "changes": changes})
    report.summary = {
        "before_paths": len(before),
        "after_paths": len(after),
        **_count(item["status"] for item in report.items),
    }
    return report


def parse_extended_attributes(data: str | bytes, *, source: str | None = None) -> ArtifactReport:
    """Parse ``lsattr`` flags and ``getfattr -d`` name/value blocks."""
    report = ArtifactReport()
    by_path: dict[str, dict[str, Any]] = {}
    current: str | None = None
    for number, line in _lines(_text(data, "extended attributes")):
        stripped = line.strip()
        if stripped.startswith("# file:"):
            current = stripped[len("# file:"):].strip()
            by_path.setdefault(current, {"path": current, "source": source, "flags": [], "attributes": {}})
            continue
        if stripped.startswith("+"):
            continue
        if current and "=" in stripped and not stripped.startswith("--"):
            key, _, value = stripped.partition("=")
            by_path[current]["attributes"][key.strip()] = value.strip().strip('"')
            continue
        match = re.match(r"^([-a-zA-Z0-9]{10,})\s+(\S+)$", stripped)
        if match:
            flags_text, path = match.groups()
            record = by_path.setdefault(path, {"path": path, "source": source, "flags": [], "attributes": {}})
            record["flags"] = sorted({LSATTR_FLAGS[char] for char in flags_text if char in LSATTR_FLAGS})
            continue
        _note(report.notes, f"unrecognised attribute line {number}")
    for record in by_path.values():
        record["immutable"] = "immutable" in record["flags"]
        if "immutable" not in record["flags"] and any(
            "immutable" in key.lower() and str(value).strip('"').lower() not in ("", "0", "false")
            for key, value in record["attributes"].items()
        ):
            record["flags"] = sorted(record["flags"] + ["immutable"])
            record["immutable"] = True
        report.items.append(record)
    report.summary = {
        "paths": len(report.items),
        "immutable": sum(1 for item in report.items if item["immutable"]),
        "append_only": sum(1 for item in report.items if "append_only" in item["flags"]),
    }
    return report


# ---------------------------------------------------------------------------
# G-0198 / G-0199: SELinux and AppArmor events


def _safe_resource(value: str | None) -> str | None:
    if not value:
        return None
    normalized = value.replace("\\", "/")
    parts = normalized.rsplit("/", 1)
    directory = parts[0] if len(parts) > 1 else ""
    if directory.startswith(("/home", "/Users", "/root")):
        return "<redacted>/" + (parts[1] if len(parts) > 1 else normalized)
    return normalized


def parse_selinux_avc(data: str | bytes, *, max_events: int = MAX_ITEMS) -> ArtifactReport:
    """Parse SELinux AVC denials and group-ready records by domain."""
    report = ArtifactReport()
    timestamp, _ = None, None
    for number, line in _lines(_text(data, "SELinux AVC log")):
        if "avc:" not in line or "denied" not in line:
            continue
        if len(report.items) >= max_events:
            _note(report.notes, f"event limit of {max_events} reached")
            break
        perms_match = re.search(r"denied\s+\{([^}]*)\}", line)
        permissions = [token.strip() for token in perms_match.group(1).split() if token.strip()] if perms_match else []
        source = re.search(r"\bscontext=([^\s]+)", line)
        target = re.search(r"\btcontext=([^\s]+)", line)
        klass = re.search(r"\btclass=([^\s]+)", line)
        name_match = re.search(r'\bname="([^"]+)"', line)
        # auditd carries an epoch in audit(...); RFC 3164 syslog prefixes have
        # no year, so keep them verbatim instead of inventing one.
        audit_match = re.search(r"audit\((\d+)(?:\.(\d+))?:\d+\)", line)
        syslog_match = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
        timestamp, _ = _parse_timestamp(audit_match.group(1)) if audit_match else (None, None)
        raw_timestamp = syslog_match.group(1) if syslog_match else None
        if timestamp is None and raw_timestamp:
            _note(report.notes, f"line {number}: syslog timestamp has no year; kept verbatim")
        report.items.append({
            "line": number,
            "timestamp": timestamp,
            "raw_timestamp": raw_timestamp,
            "source_domain": source.group(1) if source else None,
            "target_context": target.group(1) if target else None,
            "target_class": klass.group(1) if klass else None,
            "permissions": permissions,
            "resource": _safe_resource(name_match.group(1) if name_match else None),
            "permissive": "permissive=1" in line,
        })
    report.summary = {
        "denials": len(report.items),
        "by_domain": _count(str(item["source_domain"]) for item in report.items),
        "by_class": _count(str(item["target_class"]) for item in report.items),
    }
    return report


def group_avc_denials(items: Iterable[Mapping[str, Any]]) -> ArtifactReport:
    """Aggregate parsed AVC denials by source domain."""
    groups: dict[str, dict[str, Any]] = {}
    for item in items:
        domain = str(item.get("source_domain") or "unknown")
        group = groups.setdefault(domain, {"domain": domain, "count": 0, "permissions": set(), "classes": set(), "targets": set()})
        group["count"] += 1
        group["permissions"].update(item.get("permissions") or [])
        if item.get("target_class"):
            group["classes"].add(item["target_class"])
        if item.get("target_context"):
            group["targets"].add(item["target_context"])
    report = ArtifactReport()
    for domain in sorted(groups):
        group = groups[domain]
        report.items.append({
            "domain": domain,
            "count": group["count"],
            "permissions": sorted(group["permissions"]),
            "classes": sorted(group["classes"]),
            "target_contexts": sorted(group["targets"]),
        })
    report.summary = {"domains": len(report.items), "denials": sum(item["count"] for item in report.items)}
    return report


def parse_apparmor_logs(
    data: str | bytes,
    profiles: str | bytes | None = None,
    *,
    max_events: int = MAX_ITEMS,
) -> ArtifactReport:
    """Relate AppArmor events to declared profiles, without enforcement."""
    declared: set[str] = set()
    if profiles is not None:
        for line in _text(profiles, "AppArmor profiles").splitlines():
            match = re.match(r"^\s*profile\s+\"?([^\"{\s]+)", line)
            if match:
                safe_profile = _safe_resource(match.group(1))
                if safe_profile:
                    declared.add(safe_profile)
    report = ArtifactReport()
    for number, line in _lines(_text(data, "AppArmor log")):
        if "apparmor=" not in line:
            continue
        if len(report.items) >= max_events:
            _note(report.notes, f"event limit of {max_events} reached")
            break
        fields = dict(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)="([^"]*)"', line))
        raw_profile = fields.get("profile")
        profile = _safe_resource(raw_profile)
        if profile != raw_profile:
            _note(report.notes, f"line {number}: profile path in a user directory redacted")
        event = fields.get("apparmor", "unknown")
        report.items.append({
            "line": number,
            "event": event,
            "operation": fields.get("operation"),
            "profile": profile,
            "declared": profile in declared if profile else None,
            "denied_mask": fields.get("denied_mask"),
            "resource": _safe_resource(fields.get("name")),
        })
    report.summary = {
        "events": len(report.items),
        "declared_profiles": len(declared),
        "by_profile": _count(str(item["profile"]) for item in report.items),
        "undeclared": sum(1 for item in report.items if item["profile"] and not item["declared"]),
    }
    return report


# ---------------------------------------------------------------------------
# G-0200: per-family artifact checklist


def checklist_for_family(family: str) -> list[dict[str, str]]:
    """Return the static checklist for one distribution family."""
    key = family.strip().lower()
    if key not in FAMILY_ARTIFACTS:
        raise KeyError(f"unknown family {family!r}; expected one of {sorted(FAMILY_ARTIFACTS)}")
    return [dict(item) for item in FAMILY_ARTIFACTS[key]]


def build_artifact_checklist(
    collected: Iterable[Any] | Mapping[str, Iterable[Any]] | None = None,
    *,
    family: str | None = None,
) -> ArtifactReport:
    """Mark expected artifacts as present/missing from a collection list.

    ``collected`` is a mapping of family to paths, a flat list of paths or
    None (all entries reported as missing). Paths are opaque labels; no
    filesystem access occurs.
    """
    families: dict[str, list[str]] = {}
    if collected is None:
        collected = {}
    if isinstance(collected, Mapping):
        for key, value in collected.items():
            families[str(key).strip().lower()] = [str(path).replace("\\", "/").rstrip("/") for path in value]
    else:
        flat = [str(path).replace("\\", "/").rstrip("/") for path in collected]
        families["__all__"] = flat
    selected = sorted(FAMILY_ARTIFACTS) if family is None else [family.strip().lower()]
    report = ArtifactReport()
    for name in selected:
        if name not in FAMILY_ARTIFACTS:
            _note(report.notes, f"unknown family {name!r} ignored")
            continue
        paths = families.get(name, []) + families.get("__all__", [])
        for artifact in checklist_for_family(name):
            expected = artifact["path"].rstrip("/")
            present = any(path == expected or path.endswith(expected) for path in paths)
            report.items.append({**artifact, "family": name, "status": "present" if present else "missing"})
    _note(report.notes, "labels only; no filesystem existence check is performed")
    report.summary = {
        "families": sorted({item["family"] for item in report.items}),
        "artifacts": len(report.items),
        "present": sum(1 for item in report.items if item["status"] == "present"),
        "missing": sum(1 for item in report.items if item["status"] == "missing"),
    }
    return report
