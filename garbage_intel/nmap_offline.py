"""Offline, bounded reader and analysis verbs for operator-supplied Nmap XML.

No network, no subprocess, no execution of input. All functions are pure and
never mutate caller-supplied data. Malformed data becomes ``issues`` with
stable reason codes; invalid argument types raise TypeError/ValueError.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from typing import Any, Iterable
from xml.etree import ElementTree as ET

MAX_XML_BYTES = 10 * 1024 * 1024
MAX_HOSTS = 20_000
MAX_ELEMENTS = 200_000
MAX_TEXT = 100_000

REASON_CODES = (
    "XML_INVALID", "XML_TOO_LARGE", "DTD_FORBIDDEN", "HOST_LIMIT", "ELEMENT_LIMIT",
    "MISSING_FIELD", "UNKNOWN_FIELD", "DUPLICATE_ID", "DIGEST_MISMATCH",
    "NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED", "TAMPER_EVIDENCE_ONLY",
    "INVALID_FORMAT", "INVALID_SECTION", "BOUNDED",
)
PEOPLE_KEYS = frozenset({"username", "user", "author", "email", "owner", "person", "fullname", "created_by", "analyst", "operator"})
FORMATS = ("json", "jsonl", "csv", "markdown", "html")


class NmapError(ValueError):
    """Invalid argument or unacceptable input."""


def _canonical(value: Any) -> str:
    def conv(v: Any) -> Any:
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, (set, frozenset)):
            return sorted(conv(x) for x in v)
        if isinstance(v, dict):
            return {str(k): conv(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
        if isinstance(v, (list, tuple)):
            return [conv(x) for x in v]
        return v
    try:
        return json.dumps(conv(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise NmapError(f"CANNOT_CANONICALISE: {exc}") from exc


def stable_id(value: Any) -> str:
    """Stable SHA-256 of the canonical representation."""
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _clean(text: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(text))[:MAX_TEXT]


def _is_people(key: str) -> bool:
    norm = re.sub(r"[^a-z]", "", re.sub(r"\s+", "", str(key)).lower())
    return norm in PEOPLE_KEYS or any(p in norm for p in ("username", "email", "fullname"))


def _filter(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _filter(v) for k, v in obj.items() if not _is_people(k)}
    if isinstance(obj, (list, tuple)):
        return [_filter(v) for v in obj]
    return obj


def coerce_source(source: Any) -> bytes:
    """Accept XML bytes, text or a read-only filesystem path."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
    elif isinstance(source, str):
        if "<" in source:
            data = source.encode("utf-8")
        else:
            # Local callers only: the HTTP layer always passes bytes.
            with open(source, "rb") as fh:
                data = fh.read(MAX_XML_BYTES + 1)
    else:
        raise TypeError("source must be bytes, str XML, or a filesystem path")
    if len(data) > MAX_XML_BYTES:
        raise NmapError("XML_TOO_LARGE")
    # Real ``nmap -oX`` output declares ``<!DOCTYPE nmaprun>``; that plain
    # declaration is allowed. Entity declarations and internal subsets are not.
    declarations = re.findall(rb"<!\s*(?:DOCTYPE|ENTITY)[^>]*>?", data, re.IGNORECASE)
    if any(not re.fullmatch(rb"<!DOCTYPE\s+[A-Za-z_][\w.-]*\s*>", item) for item in declarations):
        raise NmapError("DTD_FORBIDDEN")
    return data


def parse_nmap_xml(source: Any) -> dict:
    """Parse Nmap XML into bounded host/port/service records with provenance."""
    data = coerce_source(source)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise NmapError(f"XML_INVALID: {exc}") from exc
    hosts: list[dict] = []
    issues: list[str] = []
    elements = 0
    for host in root.findall(".//host"):
        if len(hosts) >= MAX_HOSTS:
            issues.append("HOST_LIMIT: truncated")
            break
        addresses = []
        for addr in host.findall("address"):
            elements += 1
            if elements > MAX_ELEMENTS:
                issues.append("ELEMENT_LIMIT: truncated")
                break
            value = addr.get("addr")
            if value:
                addresses.append({"type": _clean(addr.get("addrtype", "")), "value": _clean(value)})
        ports = []
        for port in host.findall(".//port"):
            elements += 1
            if elements > MAX_ELEMENTS:
                issues.append("ELEMENT_LIMIT: truncated")
                break
            service = port.find("service")
            ports.append({
                "port": _clean(port.get("portid", "")),
                "protocol": _clean(port.get("protocol", "")),
                "state": _clean((port.find("state").get("state", "") if port.find("state") is not None else "")),
                "service": _clean(service.get("name", "")) if service is not None else "",
                "provenance": "host -> ports -> port",
            })
        record = {
            "addresses": addresses,
            "ports": ports,
            "provenance": "nmaprun -> host",
        }
        record["id"] = host_key(record)
        hosts.append(record)
    return {
        "hosts": hosts,
        "issues": issues,
        "notes": ["offline reader", "analyst-supplied export only", "no active scan performed"],
        "totals": {"hosts": len(hosts), "ports": sum(len(h["ports"]) for h in hosts), "skipped": 0},
    }


def host_key(record: dict) -> str:
    """Identity of a host across scans: its declared addresses.

    Two exports of the same host keep the same key when a port opens or
    closes, so compare/track report it as ``changed`` instead of a
    removal plus an addition. A host with no address falls back to the
    digest of its content.
    """
    addresses = sorted(
        f"{a.get('type', '')}:{a.get('value', '')}"
        for a in record.get("addresses", []) if isinstance(a, dict) and a.get("value")
    )
    if addresses:
        return stable_id({"addresses": addresses})
    return stable_id({"addresses": [], "ports": record.get("ports", [])})


def _records(source: Any) -> list[dict]:
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("host records must be objects")
        return _filter(source)
    return parse_nmap_xml(source)["hosts"]


def _port_key(port: Any) -> tuple[str, str]:
    if not isinstance(port, dict):
        return ("", str(port))
    return (str(port.get("protocol", "")), str(port.get("port", "")))


def inventory_nmap(source: Any) -> list[dict]:
    """Stable, deduplicated host/service catalogue.

    A host that appears twice in one export (same addresses) is merged:
    its ports are united by protocol and port number, first seen wins.
    """
    merged: dict[str, dict] = {}
    for host in _records(source):
        hid = str(host.get("id") or host_key(host))
        ports = [p for p in _filter(host.get("ports", [])) if isinstance(p, dict)]
        if hid not in merged:
            merged[hid] = {"id": hid, "addresses": _filter(host.get("addresses", [])),
                           "ports": [], "provenance": host.get("provenance", "")}
        known = {_port_key(p) for p in merged[hid]["ports"]}
        for port in ports:
            if _port_key(port) not in known:
                known.add(_port_key(port))
                merged[hid]["ports"].append(port)
    for host in merged.values():
        host["ports"].sort(key=lambda p: (_port_key(p)[0], _port_key(p)[1].zfill(5)))
    return sorted(merged.values(), key=lambda h: h["id"])


def validate_nmap(source: Any) -> dict:
    """Per-record validation with stable reason codes."""
    issues: list[str] = []
    hosts = _records(source)
    ids: set[str] = set()
    for i, host in enumerate(hosts):
        if not isinstance(host, dict):
            issues.append(f"MISSING_FIELD: record {i} is not an object")
            continue
        hid = host.get("id")
        if not hid:
            issues.append(f"MISSING_FIELD: record {i} has no id")
        elif hid in ids:
            issues.append(f"DUPLICATE_ID: {hid}")
        else:
            ids.add(hid)
        for port in host.get("ports", []):
            if not isinstance(port, dict) or not port.get("port"):
                issues.append(f"MISSING_FIELD: record {i} port has no port id")
    return {"valid": not issues, "issues": issues, "notes": ["offline validation"], "totals": {"records": len(hosts)}}


def classify_nmap(source: Any) -> list[dict]:
    """Deterministic host/port classification with reason codes."""
    out = []
    for host in inventory_nmap(source):
        ports = host.get("ports", [])
        open_ports = [p for p in ports if str(p.get("state", "")).lower() == "open"]
        label = "open-host" if open_ports else ("closed-host" if ports else "no-port-data")
        out.append({"id": host["id"], "class": label,
                    "reason_codes": ["PORT_OPEN" if open_ports else "PORT_CLOSED"],
                    "evidence": {"open_ports": len(open_ports), "ports": len(ports)}})
    return sorted(out, key=lambda r: r["id"])


def compare_nmap(left: Any, right: Any) -> dict:
    """Compare two exports by stable host id; no guessed identities."""
    a = {h["id"]: h for h in inventory_nmap(left)}
    b = {h["id"]: h for h in inventory_nmap(right)}
    return {
        "added": sorted(set(b) - set(a)),
        "removed": sorted(set(a) - set(b)),
        "changed": sorted(k for k in set(a) & set(b) if stable_id(a[k]) != stable_id(b[k])),
        "notes": ["comparison by stable id only", "no people correlation"],
    }


def detect_nmap_changes(left: Any, right: Any) -> dict:
    diff = compare_nmap(left, right)
    return {"verdicts": [{"id": i, "verdict": "added"} for i in diff["added"]]
            + [{"id": i, "verdict": "removed"} for i in diff["removed"]]
            + [{"id": i, "verdict": "changed"} for i in diff["changed"]],
            "totals": {k: len(v) for k, v in diff.items() if isinstance(v, list)},
            "notes": ["no causal inference"]}


def correlate_nmap(source: Any) -> dict:
    """Link hosts, addresses and ports with per-field provenance."""
    links = []
    for host in inventory_nmap(source):
        for address in host.get("addresses", []):
            links.append({"from": host["id"], "to": _clean(address.get("value", "")),
                          "field": "addresses", "provenance": host.get("provenance", "")})
        for port in host.get("ports", []):
            links.append({"from": host["id"], "to": _clean(port.get("port", "")),
                          "field": "port", "provenance": port.get("provenance", "")})
    return {"links": links, "notes": ["links between technical records only", "no people correlation"]}


def verify_nmap_integrity(source: Any, declared_digest: str | list | None = None) -> dict:
    """SHA-256 tamper evidence over the canonical inventory.

    ``declared_digest`` is either the ``head`` of an earlier run (one string)
    or its ``item_digests`` list. Only the list form can say *which* host
    differs: ``first_mismatch`` is then the first differing position, or the
    length of the shorter list when one export has extra hosts.
    """
    items = inventory_nmap(source)
    digests = [stable_id(item) for item in items]
    head = hashlib.sha256("".join(digests).encode("utf-8")).hexdigest()
    first_mismatch = None
    reasons: list[str] = []
    if isinstance(declared_digest, str) and declared_digest:
        if declared_digest != head:
            reasons.append("DIGEST_MISMATCH")
    elif isinstance(declared_digest, (list, tuple)):
        declared = [str(d) for d in declared_digest]
        for i, (want, got) in enumerate(zip(declared, digests)):
            if want != got:
                first_mismatch = i
                break
        else:
            if len(declared) != len(digests):
                first_mismatch = min(len(declared), len(digests))
        if first_mismatch is not None:
            reasons.append("DIGEST_MISMATCH")
    elif declared_digest not in (None, ""):
        raise TypeError("declared_digest must be a string or a list of strings")
    return {"valid": not reasons, "head": head, "item_digests": digests,
            "first_mismatch": first_mismatch, "reason_codes": reasons,
            "notes": ["tamper evidence only", "not a digital signature", "not a trusted timestamp"]}


def _by_port(items: list[dict]) -> dict[str, list[str]]:
    """Port number -> every host id that declares it (many hosts share 22)."""
    out: dict[str, set[str]] = {}
    for item in items:
        for port in item.get("ports", []):
            out.setdefault(str(port.get("port", "")), set()).add(item["id"])
    return {port: sorted(ids) for port, ids in sorted(out.items())}


def index_nmap(source: Any) -> dict:
    items = inventory_nmap(source)
    return {"schema": "nmap-index/v1", "by_id": {i["id"]: i for i in items},
            "by_port": _by_port(items),
            "digest": stable_id(items), "totals": {"hosts": len(items)}}


def explain_nmap(source: Any) -> dict:
    statements = []
    for host in inventory_nmap(source):
        statements.append({"subject": host["id"],
                           "statement": f"Declared {len(host.get('addresses', []))} addresses and {len(host.get('ports', []))} ports.",
                           "reasons": ["ADDRESS_COUNT", "PORT_COUNT"],
                           "evidence_refs": [host.get("provenance", "")],
                           "notes": ["NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED"]})
    return {"statements": statements, "notes": ["descriptive statements only", "no attribution"]}


def _cell(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    text = text.replace("\r", " ").replace("\n", " ")
    # Spreadsheet formula injection: a leading =, +, - or @ is neutralised.
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def export_nmap(source: Any, fmt: str = "json") -> str:
    if fmt not in FORMATS:
        raise NmapError(f"INVALID_FORMAT: {fmt}")
    items = _filter(inventory_nmap(source))
    if fmt == "json":
        return json.dumps(items, sort_keys=True, ensure_ascii=False)
    if fmt == "jsonl":
        return "\n".join(json.dumps(i, sort_keys=True, ensure_ascii=False) for i in items)
    header = ["id", "addresses", "ports"]
    rows = [[_cell(item["id"]), _cell(item.get("addresses", [])), _cell(item.get("ports", []))] for item in items]
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)
        return buf.getvalue()
    if fmt == "markdown":
        def md(cell: str) -> str:
            return cell.replace("\\", "\\\\").replace("|", "\\|")
        lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
        lines += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
        return "\n".join(lines)
    import html
    head = "".join(f"<th>{html.escape(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def report_nmap(source: Any, sections: Iterable[str] | None = None) -> dict:
    allow = ("inventory", "validate", "classify", "correlate", "explain", "integrity")
    selected = list(sections) if sections is not None else list(allow)
    unknown = [s for s in selected if s not in allow]
    if unknown:
        raise NmapError(f"INVALID_SECTION: {unknown[0]}")
    builders = {
        "inventory": lambda: inventory_nmap(source),
        "validate": lambda: validate_nmap(source),
        "classify": lambda: classify_nmap(source),
        "correlate": lambda: correlate_nmap(source),
        "explain": lambda: explain_nmap(source),
        "integrity": lambda: verify_nmap_integrity(source),
    }
    out = {section: builders[section]() for section in selected}
    out["method"] = "offline parsing of analyst-supplied Nmap XML; no active scanning; no people data"
    out["notes"] = ["NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED"]
    return out


def track_nmap(previous: Any, current: Any) -> dict:
    diff = compare_nmap(previous, current)
    status = "unchanged" if not (diff["added"] or diff["removed"] or diff["changed"]) else "changed"
    return {"status": status, "added": diff["added"], "removed": diff["removed"],
            "changed": diff["changed"], "notes": ["compares supplied snapshots only", "no scheduler"]}
