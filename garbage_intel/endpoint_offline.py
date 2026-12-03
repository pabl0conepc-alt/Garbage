"""Offline host inventory from osquery and Fleet exports the analyst supplies.

Three export shapes are read, all as JSON text or bytes:

* **Fleet**: ``{"hosts": [...]}`` from the hosts list, or ``{"host": {...}}``
  from a single host, optionally with its ``software`` list.
* **osquery snapshot**: ``{"host": {...}, "tables": {"system_info": [...],
  "os_version": [...], "deb_packages": [...], ...}}``, the output of
  ``osqueryi --json`` for each table gathered under its table name. A list of
  such objects is read as several hosts.
* **osquery results log**: JSON Lines from ``osqueryd``'s filesystem logger,
  one result per line with ``hostIdentifier``, ``name``, ``unixTime`` and
  either ``snapshot`` rows or a differential ``action``/``columns`` pair.

Nothing here contacts an endpoint, runs osquery or Fleet, opens a socket or
executes input. Tables and fields that describe people (``users``,
``logged_in_users``, ``shell_history``, Fleet ``device_mapping``, any
``username``/``email`` field...) are dropped on read and only counted.

The twelve backlog verbs (inventory, validate, classify, compare, detect
changes, correlate, explain, export, report, index, track, verify integrity)
accept either an export or the host list returned by
:func:`inventory_endpoint`.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .offline_common import (
    FORMATS,
    OfflineError,
    clean_text,
    drop_people,
    export_table,
    is_people_key,
    json_depth_ok,
    stable_id,
    verify_digests,
)

MAX_BYTES = 10 * 1024 * 1024
MAX_HOSTS = 20_000
MAX_ROWS = 500_000
MAX_SOFTWARE_PER_HOST = 50_000
_MAX_EPOCH = 253_402_300_799  # 9999-12-31T23:59:59Z

REASON_CODES = (
    "JSON_INVALID", "TOO_LARGE", "UNKNOWN_FORMAT", "HOST_LIMIT", "ROW_LIMIT",
    "LINE_INVALID", "TABLE_NOT_LIST", "ROW_NOT_OBJECT", "PEOPLE_TABLE_OMITTED",
    "NO_IDENTITY", "WEAK_IDENTITY", "DUPLICATE_HOST_MERGED", "DUPLICATE_ID",
    "MISSING_PLATFORM", "MISSING_OS_VERSION", "SOFTWARE_WITHOUT_VERSION",
    "PORT_INVALID", "DIGEST_MISMATCH", "INVALID_FORMAT", "INVALID_SECTION",
)

# osquery tables that list accounts, sessions, typed commands or personal
# browser data. They are never read.
PEOPLE_TABLES = frozenset({
    "users", "logged_in_users", "last", "lastlog", "shell_history", "groups",
    "user_groups", "user_ssh_keys", "authorized_keys", "known_hosts",
    "chrome_extensions", "firefox_addons", "safari_extensions", "browser_plugins",
    "account_policy_data", "ad_config", "wifi_networks", "wifi_survey",
    "keychain_items", "keychain_acls", "user_events", "user_interaction_events",
    "logon_sessions", "windows_crashes", "shellbags", "userassist",
})

# table -> (name column(s), version column(s))
SOFTWARE_TABLES = {
    "programs": (("name",), ("version",)),
    "deb_packages": (("name",), ("version",)),
    "rpm_packages": (("name",), ("version",)),
    "apps": (("bundle_name", "name", "display_name"), ("bundle_short_version", "bundle_version")),
    "homebrew_packages": (("name",), ("version",)),
    "chocolatey_packages": (("name",), ("version",)),
    "python_packages": (("name",), ("version",)),
    "npm_packages": (("name",), ("version",)),
    "portage_packages": (("package",), ("version",)),
    "pkg_packages": (("name",), ("version",)),
    "atom_packages": (("name",), ("version",)),
    "deb_packages_ext": (("name",), ("version",)),
}

_HOST_FIELDS = (
    "hostname", "platform", "os_name", "os_version", "osquery_version", "arch",
    "hardware_model", "cpu_brand", "memory_bytes", "primary_ip", "primary_mac",
)
_LINUX = ("ubuntu", "debian", "rhel", "centos", "fedora", "amzn", "arch", "suse", "opensuse",
          "rocky", "almalinux", "oracle", "gentoo", "linux", "manjaro", "kali", "alpine", "nixos")
_PROTOCOLS = {"6": "tcp", "17": "udp", "132": "sctp", "tcp": "tcp", "udp": "udp", "sctp": "sctp"}


class EndpointError(OfflineError):
    """Invalid argument or unacceptable endpoint export."""


def _issue(code: str, where: str, detail: str = "") -> dict:
    return {"code": code, "where": where, "detail": clean_text(detail, 300)}


def os_family(platform: Any) -> str:
    """windows, macos, linux, bsd, chromeos or unknown, from an osquery/Fleet platform."""
    value = str(platform or "").strip().lower()
    if not value:
        return "unknown"
    if value.startswith("windows"):
        return "windows"
    if value in ("darwin", "macos", "mac os x", "osx"):
        return "macos"
    if value in ("chrome", "chromeos"):
        return "chromeos"
    if value.endswith("bsd"):
        return "bsd"
    if value in _LINUX or "linux" in value:
        return "linux"
    return "unknown"


def split_os_version(text: Any) -> tuple[str, str]:
    """Fleet joins OS name and version in one string; split at the first number.

    "Ubuntu 22.04.1 LTS" -> ("Ubuntu", "22.04.1 LTS");
    "Microsoft Windows 11 Pro 23H2" -> ("Microsoft Windows", "11 Pro 23H2").
    """
    words = str(text or "").split()
    for index, word in enumerate(words):
        if any(ch.isdigit() for ch in word):
            return " ".join(words[:index]), " ".join(words[index:])
    return " ".join(words), ""


# ---------------------------------------------------------------------------
# Reading


def coerce_source(source: Any) -> Any:
    """Decode an export. Text is always JSON or JSON Lines, never a path.

    ``pathlib.Path`` is read (bounded) for local callers. A ``dict`` is taken
    as an already-decoded export.
    """
    if isinstance(source, Path):
        with source.open("rb") as handle:
            source = handle.read(MAX_BYTES + 1)
    if isinstance(source, dict):
        return source
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > MAX_BYTES:
            raise EndpointError("TOO_LARGE")
        text = data.decode("utf-8", "replace")
    elif isinstance(source, str):
        if len(source.encode("utf-8")) > MAX_BYTES:
            raise EndpointError("TOO_LARGE")
        text = source
    else:
        raise TypeError("source must be JSON text, bytes, a dict, a pathlib.Path or a host list")
    text = text.lstrip("﻿").strip()
    if not text:
        raise EndpointError("JSON_INVALID: empty export")
    try:
        whole = json.loads(text)
    except RecursionError as exc:
        raise EndpointError("JSON_INVALID: nesting too deep") from exc
    except ValueError:
        pass
    else:
        if not json_depth_ok(whole):
            raise EndpointError("JSON_INVALID: nesting too deep")
        return whole
    lines = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(lines) >= MAX_ROWS:
            raise EndpointError("ROW_LIMIT: too many log lines")
        try:
            parsed = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise EndpointError(f"JSON_INVALID: line {number}: {exc}") from exc
        if not json_depth_ok(parsed):
            raise EndpointError(f"JSON_INVALID: nesting too deep on line {number}")
        lines.append((number, parsed))
    return {"__jsonl__": lines}


def _first(row: dict, names: Iterable[str]) -> tuple[str, str]:
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return name, clean_text(value, 512)
    return "", ""


class _Host:
    """Mutable accumulator for one host while reading."""

    def __init__(self) -> None:
        self.fields: dict[str, Any] = {}
        self.provenance: dict[str, str] = {}
        self.identity: dict[str, str] = {}
        self.software: dict[tuple[str, str], dict] = {}
        self.ports: dict[tuple[str, str, str], dict] = {}
        self.tables: dict[str, int] = {}
        self.times: list[int] = []
        # In a results log later lines are newer, so they overwrite.
        self.latest_wins = False

    def set(self, field: str, value: Any, where: str) -> None:
        if value in (None, "") or (field in self.fields and not self.latest_wins):
            return
        if field == "memory_bytes":
            try:
                value = int(value)
            except (TypeError, ValueError):
                return
        else:
            value = clean_text(value, 512)
        self.fields[field] = value
        self.provenance[field] = where

    def claim(self, kind: str, value: Any, where: str) -> None:
        if value in (None, "") or kind in self.identity:
            return
        self.identity[kind] = clean_text(value, 256)
        self.provenance.setdefault("identity." + kind, where)

    def add_software(self, name: str, version: str, source: str, where: str) -> None:
        if not name or len(self.software) >= MAX_SOFTWARE_PER_HOST:
            return
        key = (source, name.lower())
        self.software.setdefault(key, {"name": name, "version": version, "source": source, "provenance": where})

    def remove_software(self, name: str, source: str) -> None:
        self.software.pop((source, name.lower()), None)

    @staticmethod
    def _port_key(row: dict) -> tuple[str, str, str]:
        raw = clean_text(row.get("protocol", ""), 8)
        return (_PROTOCOLS.get(raw.lower(), raw), clean_text(row.get("port", ""), 16),
                clean_text(row.get("address", ""), 64))

    def add_port(self, row: dict, where: str) -> None:
        protocol, port, address = self._port_key(row)
        if port:
            self.ports.setdefault((protocol, port, address), {
                "port": port, "protocol": protocol, "address": address, "provenance": where})

    def remove_port(self, row: dict) -> None:
        self.ports.pop(self._port_key(row), None)


def _read_table(host: _Host, table: str, rows: Any, where: str, issues: list, counters: dict,
                action: str = "snapshot") -> None:
    table = str(table)
    if table in PEOPLE_TABLES:
        counters["people_tables"] += 1
        issues.append(_issue("PEOPLE_TABLE_OMITTED", where, table))
        return
    if not isinstance(rows, list):
        issues.append(_issue("TABLE_NOT_LIST", where, table))
        return
    host.tables[table] = host.tables.get(table, 0) + len(rows)
    for index, row in enumerate(rows):
        counters["rows"] += 1
        if counters["rows"] > MAX_ROWS:
            raise EndpointError("ROW_LIMIT: too many table rows")
        at = f"{where}[{index}]"
        if not isinstance(row, dict):
            issues.append(_issue("ROW_NOT_OBJECT", at))
            continue
        counters["people_fields"] += sum(1 for k in row if is_people_key(k))
        if table == "system_info":
            host.claim("uuid", row.get("uuid"), at + ".uuid")
            host.claim("serial", row.get("hardware_serial"), at + ".hardware_serial")
            host.set("hostname", row.get("hostname"), at + ".hostname")
            host.set("hardware_model", row.get("hardware_model"), at + ".hardware_model")
            host.set("cpu_brand", row.get("cpu_brand"), at + ".cpu_brand")
            host.set("memory_bytes", row.get("physical_memory"), at + ".physical_memory")
            host.set("arch", row.get("cpu_type"), at + ".cpu_type")
        elif table == "os_version":
            host.set("os_name", row.get("name"), at + ".name")
            host.set("os_version", row.get("version"), at + ".version")
            host.set("platform", row.get("platform"), at + ".platform")
            host.set("arch", row.get("arch"), at + ".arch")
        elif table == "osquery_info":
            host.set("osquery_version", row.get("version"), at + ".version")
            host.claim("uuid", row.get("uuid"), at + ".uuid")
        elif table == "listening_ports":
            if action == "removed":
                host.remove_port(row)
            else:
                host.add_port(row, at)
        elif table in SOFTWARE_TABLES:
            names, versions = SOFTWARE_TABLES[table]
            _, name = _first(row, names)
            _, version = _first(row, versions)
            if action == "removed":
                host.remove_software(name, table)
            else:
                host.add_software(name, version, table, at)


def _table_from_query(name: Any) -> str:
    """``pack_inventory_deb_packages`` or ``pack/x/deb_packages`` -> ``deb_packages``."""
    text = str(name or "")
    known = sorted(set(SOFTWARE_TABLES) | PEOPLE_TABLES | {
        "system_info", "os_version", "osquery_info", "listening_ports"}, key=len, reverse=True)
    for table in known:
        if text == table or text.endswith("/" + table) or text.endswith("_" + table):
            return table
    return text


def _read_fleet_host(host: _Host, data: dict, where: str, issues: list, counters: dict) -> None:
    for key in data:
        if is_people_key(key):
            counters["people_fields"] += 1
    host.claim("uuid", data.get("uuid"), where + ".uuid")
    host.claim("serial", data.get("hardware_serial"), where + ".hardware_serial")
    host.set("hostname", data.get("hostname"), where + ".hostname")
    host.set("platform", data.get("platform"), where + ".platform")
    os_name, os_version = split_os_version(data.get("os_version"))
    host.set("os_name", os_name, where + ".os_version")
    host.set("os_version", os_version, where + ".os_version")
    host.set("osquery_version", data.get("osquery_version"), where + ".osquery_version")
    host.set("hardware_model", data.get("hardware_model"), where + ".hardware_model")
    host.set("cpu_brand", data.get("cpu_brand"), where + ".cpu_brand")
    host.set("memory_bytes", data.get("memory"), where + ".memory")
    host.set("arch", data.get("cpu_type"), where + ".cpu_type")
    host.set("primary_ip", data.get("primary_ip"), where + ".primary_ip")
    host.set("primary_mac", data.get("primary_mac"), where + ".primary_mac")
    software = data.get("software")
    if isinstance(software, list):
        host.tables["fleet.software"] = len(software)
        for index, item in enumerate(software):
            if isinstance(item, dict):
                host.add_software(clean_text(item.get("name", ""), 512), clean_text(item.get("version", ""), 128),
                                  "fleet:" + clean_text(item.get("source", "") or "unknown", 64),
                                  f"{where}.software[{index}]")
            else:
                issues.append(_issue("ROW_NOT_OBJECT", f"{where}.software[{index}]"))
    elif software is not None:
        issues.append(_issue("TABLE_NOT_LIST", where + ".software"))
    if data.get("users") or data.get("device_mapping") or data.get("end_users"):
        counters["people_tables"] += 1
        issues.append(_issue("PEOPLE_TABLE_OMITTED", where, "users/device_mapping"))


def _finish(host: _Host, fmt: str, issues: list, where: str) -> dict | None:
    kind, value = "", ""
    for candidate in ("uuid", "serial", "host_identifier"):
        if host.identity.get(candidate):
            kind, value = candidate, host.identity[candidate]
            break
    if not kind and host.fields.get("hostname"):
        kind, value = "hostname", host.fields["hostname"]
        issues.append(_issue("WEAK_IDENTITY", where, "only a hostname identifies this host"))
    if not kind:
        issues.append(_issue("NO_IDENTITY", where, "no uuid, serial, host identifier or hostname"))
        return None
    record: dict[str, Any] = {"id": stable_id({"kind": kind, "value": value.lower()}),
                              "identity": {"kind": kind, "value": value}}
    for field in _HOST_FIELDS:
        record[field] = host.fields.get(field, "")
    record["os_family"] = os_family(record["platform"] or record["os_name"])
    record["software"] = sorted(host.software.values(), key=lambda s: (s["source"], s["name"].lower(), s["version"]))
    record["listening_ports"] = sorted(host.ports.values(),
                                       key=lambda p: (p["protocol"], p["port"].zfill(5), p["address"]))
    record["tables"] = dict(sorted(host.tables.items()))
    times = sorted(host.times)
    record["observed"] = ({"first": _iso(times[0]), "last": _iso(times[-1])} if times else None)
    record["format"] = fmt
    record["provenance"] = dict(sorted(host.provenance.items()))
    return record


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_endpoint_export(source: Any) -> dict:
    """Read one export into host records, issues and totals."""
    data = coerce_source(source)
    issues: list[dict] = []
    counters = {"rows": 0, "people_fields": 0, "people_tables": 0}
    builders: list[tuple[_Host, str]] = []
    fmt = "unknown"

    def new_host(where: str) -> _Host:
        if len(builders) >= MAX_HOSTS:
            raise EndpointError("HOST_LIMIT")
        host = _Host()
        builders.append((host, where))
        return host

    if isinstance(data, dict) and "__jsonl__" in data:
        fmt = "osquery-log"
        by_identifier: dict[str, _Host] = {}
        for number, line in data["__jsonl__"]:
            where = f"line {number}"
            if not isinstance(line, dict):
                issues.append(_issue("LINE_INVALID", where, "not an object"))
                continue
            ident = clean_text(line.get("hostIdentifier", ""), 256)
            if not ident:
                issues.append(_issue("LINE_INVALID", where, "no hostIdentifier"))
                continue
            host = by_identifier.get(ident)
            if host is None:
                host = by_identifier[ident] = new_host(f"hostIdentifier {ident}")
                host.claim("host_identifier", ident, where + ".hostIdentifier")
                host.latest_wins = True
            try:
                stamp = int(line.get("unixTime"))
            except (TypeError, ValueError, OverflowError):
                stamp = None
            # Outside 1970..9999 datetime cannot render it (OverflowError on
            # every OS, OSError for negatives on Windows): drop it like junk.
            if stamp is not None and 0 <= stamp <= _MAX_EPOCH:
                host.times.append(stamp)
            table = _table_from_query(line.get("name"))
            if isinstance(line.get("snapshot"), list):
                if table in SOFTWARE_TABLES:
                    for key in [k for k in host.software if k[0] == table]:
                        del host.software[key]
                if table == "listening_ports":
                    host.ports.clear()
                _read_table(host, table, line["snapshot"], f"{where}.snapshot", issues, counters)
            elif isinstance(line.get("columns"), dict):
                action = str(line.get("action", "added"))
                _read_table(host, table, [line["columns"]], f"{where}.columns", issues, counters, action)
            else:
                issues.append(_issue("LINE_INVALID", where, "no snapshot or columns"))
    elif isinstance(data, dict) and isinstance(data.get("hosts"), list):
        fmt = "fleet"
        for index, item in enumerate(data["hosts"]):
            if not isinstance(item, dict):
                issues.append(_issue("ROW_NOT_OBJECT", f"hosts[{index}]"))
                continue
            _read_fleet_host(new_host(f"hosts[{index}]"), item, f"hosts[{index}]", issues, counters)
    elif isinstance(data, (dict, list)) and _is_snapshot(data):
        fmt = "osquery-snapshot"
        items = data if isinstance(data, list) else [data]
        for index, item in enumerate(items):
            where = f"[{index}]" if isinstance(data, list) else "$"
            if not isinstance(item, dict):
                issues.append(_issue("ROW_NOT_OBJECT", where))
                continue
            host = new_host(where)
            meta = item.get("host") if isinstance(item.get("host"), dict) else {}
            _read_fleet_host(host, meta, where + ".host", issues, counters)
            tables = item.get("tables")
            if not isinstance(tables, dict):
                issues.append(_issue("TABLE_NOT_LIST", where + ".tables", "tables must be an object"))
                continue
            for table in sorted(tables):
                _read_table(host, table, tables[table], f"{where}.tables.{table}", issues, counters)
    elif isinstance(data, dict) and isinstance(data.get("host"), dict):
        fmt = "fleet"
        _read_fleet_host(new_host("host"), data["host"], "host", issues, counters)
    else:
        raise EndpointError("UNKNOWN_FORMAT: expected a Fleet hosts export, an osquery snapshot or a results log")

    merged: dict[str, dict] = {}
    for host, where in builders:
        record = _finish(host, fmt, issues, where)
        if record is None:
            continue
        if record["id"] in merged:
            issues.append(_issue("DUPLICATE_HOST_MERGED", where, record["identity"]["kind"]))
            _merge_into(merged[record["id"]], record)
        else:
            merged[record["id"]] = record
    hosts = sorted(merged.values(), key=lambda h: h["id"])
    notes = ["offline reader", "analyst-supplied export only", "no endpoint contacted"]
    if counters["people_fields"] or counters["people_tables"]:
        notes.append("PEOPLE_FIELDS_OMITTED")
    return {
        "format": fmt,
        "hosts": hosts,
        "issues": issues,
        "notes": notes,
        "totals": {
            "hosts": len(hosts),
            "software": sum(len(h["software"]) for h in hosts),
            "listening_ports": sum(len(h["listening_ports"]) for h in hosts),
            "rows": counters["rows"],
            "people_fields_omitted": counters["people_fields"],
            "people_tables_omitted": counters["people_tables"],
        },
    }


def _is_snapshot(data: Any) -> bool:
    items = data if isinstance(data, list) else [data]
    return bool(items) and all(isinstance(i, dict) and "tables" in i for i in items)


def _merge_into(target: dict, other: dict) -> None:
    for field in _HOST_FIELDS:
        if not target.get(field) and other.get(field):
            target[field] = other[field]
            target["provenance"][field] = other["provenance"].get(field, "")
    known = {(s["source"], s["name"].lower()) for s in target["software"]}
    target["software"] += [s for s in other["software"] if (s["source"], s["name"].lower()) not in known]
    target["software"].sort(key=lambda s: (s["source"], s["name"].lower(), s["version"]))
    ports = {(p["protocol"], p["port"], p["address"]) for p in target["listening_ports"]}
    target["listening_ports"] += [p for p in other["listening_ports"]
                                  if (p["protocol"], p["port"], p["address"]) not in ports]
    for table, count in other["tables"].items():
        target["tables"][table] = target["tables"].get(table, 0) + count


# ---------------------------------------------------------------------------
# Verbs


def _hosts(source: Any) -> list[dict]:
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("host records must be objects")
        out = []
        for item in drop_people(source):
            if not item.get("id"):
                raise EndpointError("NO_IDENTITY: host record without id")
            item.setdefault("software", [])
            item.setdefault("listening_ports", [])
            out.append(item)
        return sorted(out, key=lambda h: str(h["id"]))
    return parse_endpoint_export(source)["hosts"]


def inventory_endpoint(source: Any) -> list[dict]:
    """Stable, deduplicated host catalogue with per-field provenance."""
    return _hosts(source)


def validate_endpoint(source: Any) -> dict:
    """Per-host checks with stable reason codes; malformed data never raises."""
    issues: list[dict] = []
    if isinstance(source, list):
        hosts = _hosts(source)
    else:
        parsed = parse_endpoint_export(source)
        hosts, issues = parsed["hosts"], list(parsed["issues"])
    seen: set[str] = set()
    for host in hosts:
        where = str(host["id"])
        if host["id"] in seen:
            issues.append(_issue("DUPLICATE_ID", where))
        seen.add(host["id"])
        if not host.get("platform") and not host.get("os_name"):
            issues.append(_issue("MISSING_PLATFORM", where))
        if not host.get("os_version"):
            issues.append(_issue("MISSING_OS_VERSION", where))
        unversioned = [s.get("name", "") for s in host.get("software", []) if not s.get("version")]
        if unversioned:
            issues.append(_issue("SOFTWARE_WITHOUT_VERSION", where, f"{len(unversioned)} package(s)"))
        for port in host.get("listening_ports", []):
            text = str(port.get("port", ""))
            if not text.isdigit() or not 0 <= int(text) <= 65535:
                issues.append(_issue("PORT_INVALID", where, text))
    blocking = {"DUPLICATE_ID", "PORT_INVALID", "NO_IDENTITY", "ROW_NOT_OBJECT", "TABLE_NOT_LIST", "LINE_INVALID"}
    return {
        "valid": not any(i["code"] in blocking for i in issues),
        "issues": issues,
        "totals": {"hosts": len(hosts), "issues": len(issues)},
        "notes": ["offline validation", "warnings (missing OS data, weak identity) do not invalidate"],
    }


def _exposed(port: dict) -> bool:
    address = str(port.get("address", ""))
    return not (address.startswith("127.") or address in ("::1", "localhost"))


def classify_endpoint(source: Any) -> list[dict]:
    """OS family and exposure class per host, with the reasons behind them."""
    out = []
    for host in _hosts(source):
        family = host.get("os_family") or os_family(host.get("platform") or host.get("os_name"))
        ports = host.get("listening_ports", [])
        exposed = [p for p in ports if _exposed(p)]
        if exposed:
            exposure, reason = "exposes-services", "LISTENS_BEYOND_LOOPBACK"
        elif ports:
            exposure, reason = "loopback-only", "LISTENS_ON_LOOPBACK_ONLY"
        elif "listening_ports" in host.get("tables", {}):
            exposure, reason = "no-listeners", "LISTENING_PORTS_EMPTY"
        else:
            exposure, reason = "no-port-data", "LISTENING_PORTS_NOT_COLLECTED"
        reasons = ["OS_FAMILY_" + family.upper(), reason]
        if not host.get("software"):
            reasons.append("NO_SOFTWARE_DATA")
        out.append({"id": host["id"], "hostname": host.get("hostname", ""), "os_family": family,
                    "exposure": exposure, "reason_codes": reasons,
                    "evidence": {"software": len(host.get("software", [])), "listening_ports": len(ports),
                                 "exposed_ports": len(exposed)}})
    return out


def _software_map(host: dict) -> dict[tuple[str, str], str]:
    return {(str(s.get("source", "")), str(s.get("name", "")).lower()): str(s.get("version", ""))
            for s in host.get("software", [])}


def _port_set(host: dict) -> set[tuple[str, str, str]]:
    return {(str(p.get("protocol", "")), str(p.get("port", "")), str(p.get("address", "")))
            for p in host.get("listening_ports", [])}


def _host_diff(old: dict, new: dict) -> dict:
    fields = {f: [old.get(f, ""), new.get(f, "")] for f in _HOST_FIELDS if old.get(f, "") != new.get(f, "")}
    a, b = _software_map(old), _software_map(new)
    software = {
        "added": [{"source": k[0], "name": k[1], "version": b[k]} for k in sorted(set(b) - set(a))],
        "removed": [{"source": k[0], "name": k[1], "version": a[k]} for k in sorted(set(a) - set(b))],
        "version_changed": [{"source": k[0], "name": k[1], "before": a[k], "after": b[k]}
                            for k in sorted(set(a) & set(b)) if a[k] != b[k]],
    }
    pa, pb = _port_set(old), _port_set(new)
    ports = {"opened": [list(p) for p in sorted(pb - pa)], "closed": [list(p) for p in sorted(pa - pb)]}
    return {"fields": fields, "software": software, "listening_ports": ports}


def compare_endpoint(left: Any, right: Any) -> dict:
    """Hosts added, removed and changed between two exports, by declared identity."""
    a = {h["id"]: h for h in _hosts(left)}
    b = {h["id"]: h for h in _hosts(right)}
    changed = []
    for key in sorted(set(a) & set(b)):
        diff = _host_diff(a[key], b[key])
        if diff["fields"] or any(diff["software"].values()) or any(diff["listening_ports"].values()):
            changed.append({"id": key, "hostname": b[key].get("hostname", ""), **diff})
    return {
        "added": sorted(set(b) - set(a)),
        "removed": sorted(set(a) - set(b)),
        "changed": changed,
        "totals": {"added": len(set(b) - set(a)), "removed": len(set(a) - set(b)), "changed": len(changed)},
        "notes": ["hosts matched by declared uuid, serial, host identifier or hostname", "no people correlation"],
    }


def detect_endpoint_changes(left: Any, right: Any) -> dict:
    """Flat before/after verdicts, one per host and per changed item."""
    diff = compare_endpoint(left, right)
    verdicts = [{"id": i, "verdict": "added"} for i in diff["added"]]
    verdicts += [{"id": i, "verdict": "removed"} for i in diff["removed"]]
    for host in diff["changed"]:
        for field, (before, after) in host["fields"].items():
            verdicts.append({"id": host["id"], "verdict": "field_changed", "field": field,
                             "before": before, "after": after})
        for kind in ("added", "removed", "version_changed"):
            for item in host["software"][kind]:
                verdicts.append({"id": host["id"], "verdict": "software_" + kind, **item})
        for kind in ("opened", "closed"):
            for protocol, port, address in host["listening_ports"][kind]:
                verdicts.append({"id": host["id"], "verdict": "port_" + kind,
                                 "protocol": protocol, "port": port, "address": address})
    totals: dict[str, int] = {}
    for verdict in verdicts:
        totals[verdict["verdict"]] = totals.get(verdict["verdict"], 0) + 1
    return {"verdicts": verdicts, "totals": totals, "notes": ["no causal inference", "no guessed identities"]}


def correlate_endpoint(source: Any) -> dict:
    """Links between hosts and technical records, plus what hosts share."""
    hosts = _hosts(source)
    links = []
    by_package: dict[str, set[str]] = {}
    by_ip: dict[str, set[str]] = {}
    for host in hosts:
        for item in host.get("software", []):
            label = f"{item.get('name', '')}@{item.get('version', '')}"
            links.append({"from": host["id"], "to": label, "field": "software",
                          "provenance": item.get("provenance", "")})
            by_package.setdefault(label, set()).add(host["id"])
        for port in host.get("listening_ports", []):
            links.append({"from": host["id"], "to": f"{port.get('protocol', '')}/{port.get('port', '')}",
                          "field": "listening_port", "provenance": port.get("provenance", "")})
        if host.get("primary_ip"):
            by_ip.setdefault(host["primary_ip"], set()).add(host["id"])
    return {
        "links": links,
        "shared_software": {k: sorted(v) for k, v in sorted(by_package.items()) if len(v) > 1},
        "shared_primary_ip": {k: sorted(v) for k, v in sorted(by_ip.items()) if len(v) > 1},
        "notes": ["links between technical records only", "a shared IP can mean NAT or a reused address",
                  "no people correlation"],
    }


def verify_endpoint_integrity(source: Any, declared_digest: Any = None) -> dict:
    """SHA-256 tamper evidence over the canonical host inventory."""
    return verify_digests(inventory_endpoint(source), declared_digest)


def index_endpoint(source: Any) -> dict:
    """Serializable lookup tables: by id, package, port, OS family and hostname."""
    hosts = _hosts(source)
    by_package: dict[str, set[str]] = {}
    by_port: dict[str, set[str]] = {}
    by_family: dict[str, set[str]] = {}
    by_hostname: dict[str, set[str]] = {}
    for host in hosts:
        for item in host.get("software", []):
            by_package.setdefault(str(item.get("name", "")).lower(), set()).add(host["id"])
        for port in host.get("listening_ports", []):
            by_port.setdefault(f"{port.get('protocol', '')}/{port.get('port', '')}", set()).add(host["id"])
        family = host.get("os_family") or os_family(host.get("platform"))
        by_family.setdefault(family, set()).add(host["id"])
        if host.get("hostname"):
            by_hostname.setdefault(str(host["hostname"]).lower(), set()).add(host["id"])

    def done(table: dict[str, set[str]]) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in sorted(table.items())}

    return {
        "schema": "endpoint-index/v1",
        "by_id": {h["id"]: {"hostname": h.get("hostname", ""), "os_family": h.get("os_family", ""),
                            "software": len(h.get("software", [])),
                            "listening_ports": len(h.get("listening_ports", []))} for h in hosts},
        "by_package": done(by_package),
        "by_port": done(by_port),
        "by_os_family": done(by_family),
        "by_hostname": done(by_hostname),
        "digest": stable_id(hosts),
        "totals": {"hosts": len(hosts), "packages": len(by_package)},
    }


def explain_endpoint(source: Any) -> dict:
    """One descriptive statement per host, tied to the fields it came from."""
    statements = []
    for host in _hosts(source):
        os_text = " ".join(x for x in (host.get("os_name", ""), host.get("os_version", "")) if x) or "unknown OS"
        name = host.get("hostname") or host["id"][:12]
        identity = host.get("identity", {}).get("kind", "id")
        statements.append({
            "subject": host["id"],
            "statement": (f"Host {name} ({os_text}) was identified by {identity} and declared "
                          f"{len(host.get('software', []))} packages and "
                          f"{len(host.get('listening_ports', []))} listening ports."),
            "reasons": ["IDENTITY_" + identity.upper(), "SOFTWARE_COUNT", "PORT_COUNT"],
            "evidence_refs": sorted(set(host.get("provenance", {}).values()))[:20],
            "notes": ["NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED"],
        })
    return {"statements": statements, "notes": ["descriptive statements only", "no attribution"]}


EXPORT_COLUMNS = ("id", "hostname", "os_family", "os_name", "os_version", "osquery_version",
                  "identity_kind", "software_count", "listening_ports")


def export_endpoint(source: Any, fmt: str = "json") -> str:
    """Hosts as JSON/JSON Lines (full records) or CSV/Markdown/HTML (summary rows)."""
    if fmt not in FORMATS:
        raise EndpointError(f"INVALID_FORMAT: {fmt}")
    hosts = drop_people(inventory_endpoint(source))
    if fmt in ("json", "jsonl"):
        return export_table(hosts, EXPORT_COLUMNS, fmt)
    rows = [{
        "id": h["id"], "hostname": h.get("hostname", ""), "os_family": h.get("os_family", ""),
        "os_name": h.get("os_name", ""), "os_version": h.get("os_version", ""),
        "osquery_version": h.get("osquery_version", ""),
        "identity_kind": h.get("identity", {}).get("kind", ""),
        "software_count": str(len(h.get("software", []))),
        "listening_ports": " ".join(f"{p.get('protocol', '')}/{p.get('port', '')}"
                                    for p in h.get("listening_ports", [])),
    } for h in hosts]
    return export_table(rows, EXPORT_COLUMNS, fmt)


REPORT_SECTIONS = ("inventory", "validate", "classify", "correlate", "explain", "integrity")


def report_endpoint(source: Any, sections: Iterable[str] | None = None) -> dict:
    """Chosen sections plus the method used to produce them."""
    selected = list(sections) if sections is not None else list(REPORT_SECTIONS)
    for section in selected:
        if section not in REPORT_SECTIONS:
            raise EndpointError(f"INVALID_SECTION: {section}")
    hosts = inventory_endpoint(source)
    builders = {
        "inventory": lambda: hosts,
        "validate": lambda: validate_endpoint(source),
        "classify": lambda: classify_endpoint(hosts),
        "correlate": lambda: correlate_endpoint(hosts),
        "explain": lambda: explain_endpoint(hosts),
        "integrity": lambda: verify_endpoint_integrity(hosts),
    }
    out: dict[str, Any] = {section: builders[section]() for section in selected}
    out["method"] = ("offline reading of an analyst-supplied osquery/Fleet export; "
                     "no endpoint contacted; people tables and fields omitted")
    out["notes"] = ["NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED"]
    return out


def track_endpoint(previous: Any, current: Any) -> dict:
    """Status of the current export against the previous one."""
    diff = compare_endpoint(previous, current)
    changed = bool(diff["added"] or diff["removed"] or diff["changed"])
    return {"status": "changed" if changed else "unchanged", **diff,
            "notes": diff["notes"] + ["compares supplied snapshots only", "no scheduler"]}
