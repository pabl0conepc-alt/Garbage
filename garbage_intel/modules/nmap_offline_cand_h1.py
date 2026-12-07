"""Análise offline de saídas do Nmap (grupo H, lote H03) — candidatas.

Lê exports já fornecidos pelo operador: XML (``-oX``), grepable (``-oG``)
e saída normal (``-oN``). Normaliza hosts/portas/serviços, compara
varreduras, extrai scripts NSE, traceroutes, uptime, banners e metadados.

Tudo aqui é offline e só biblioteca padrão: nenhuma função faz
requisição de rede, executa varredura nem executa conteúdo de entrada.
A entrada nunca é mutada.

Limitação LGPD: este módulo só analisa exports de varredura da própria
rede do operador, já fornecidos por ele. Não resolve pessoas, não busca
dados pessoais e não faz doxxing; endereços IP/MAC aqui são identificadores
de infraestrutura da rede auditada.
"""

from __future__ import annotations

import re
from typing import Any, Iterable
from xml.etree import ElementTree as ET

from ..errors import ValidationError
from ..nmap_offline import coerce_source as _coerce_xml

__all__ = [
    "parse_nmap_grepable",
    "parse_nmap_normal_output",
    "nmap_os_fingerprint_compare",
    "nmap_service_drift_report",
    "nmap_port_state_timeline",
    "nmap_scan_coverage_audit",
    "nmap_script_result_extract",
    "nmap_vuln_script_summary",
    "nmap_traceroute_path_extract",
    "nmap_traceroute_topology",
    "nmap_uptime_estimate_report",
    "nmap_os_confidence_report",
    "nmap_filtered_port_report",
    "nmap_open_port_census",
    "nmap_service_banner_inventory",
    "nmap_banner_change_detect",
    "nmap_discovery_method_audit",
    "nmap_scan_metadata_audit",
    "nmap_timing_template_report",
    "nmap_dns_resolution_report",
    "nmap_mac_vendor_report",
    "nmap_ssl_cert_extract",
    "nmap_http_title_inventory",
    "nmap_smb_signing_report",
    "nmap_ssh_hostkey_inventory",
]

_MAX_TEXT = 5 * 1024 * 1024
_MAX_HOSTS = 20_000
_MAX_PORTS_PER_HOST = 65_536
_OS_LOW_ACCURACY = 85
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_VULN_MARKERS = ("VULNERABLE", "vulnerable", "CVE-", "exploitable")


def _clean(text: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> float | None:
    """Float de ``value`` ou None quando não for número."""
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _require_text(source: Any, name: str = "source") -> str:
    """Texto de entrada (str ou bytes) com limite de tamanho."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return data.decode("utf-8", "replace")
    if isinstance(source, str):
        if len(source.encode("utf-8", "replace")) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return source
    raise TypeError(f"{name} must be str or bytes")


def _scripts_of(elem: Any) -> list[dict[str, str]]:
    """Scripts NSE (``<script>``) de um elemento XML como registros."""
    scripts: list[dict[str, str]] = []
    if elem is None:
        return scripts
    for script in elem.findall("script"):
        scripts.append({
            "id": _clean(script.get("id", "")),
            "output": _clean(script.get("output", ""), 8192),
        })
    return scripts


def _parse_nmap_xml_full(source: Any) -> dict[str, Any]:
    """XML do Nmap em varredura rica: hosts completos + metadados."""
    try:
        data = _coerce_xml(source)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValidationError(f"XML_INVALID: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValidationError("XML_INVALID: root element is not nmaprun")
    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        if len(hosts) >= _MAX_HOSTS:
            break
        addresses: list[dict[str, str]] = []
        for addr in host.findall("address"):
            value = _clean(addr.get("addr", ""))
            if not value:
                continue
            addresses.append({
                "type": _clean(addr.get("addrtype", "")),
                "value": value,
                "vendor": _clean(addr.get("vendor", "")),
            })
        status_el = host.find("status")
        status = {
            "state": _clean(status_el.get("state", "")) if status_el is not None else "",
            "reason": _clean(status_el.get("reason", "")) if status_el is not None else "",
        }
        hostnames = [
            {"name": _clean(hn.get("name", "")), "type": _clean(hn.get("type", ""))}
            for hn in host.findall("hostnames/hostname") if hn.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for port in host.findall("ports/port"):
            if len(ports) >= _MAX_PORTS_PER_HOST:
                break
            service_el = port.find("service")
            state_el = port.find("state")
            ports.append({
                "port": _to_int(port.get("portid")) or 0,
                "protocol": _clean(port.get("protocol", "")),
                "state": _clean(state_el.get("state", "")) if state_el is not None else "",
                "reason": _clean(state_el.get("reason", "")) if state_el is not None else "",
                "service": _clean(service_el.get("name", "")) if service_el is not None else "",
                "product": _clean(service_el.get("product", "")) if service_el is not None else "",
                "version": _clean(service_el.get("version", "")) if service_el is not None else "",
                "extrainfo": _clean(service_el.get("extrainfo", "")) if service_el is not None else "",
                "scripts": _scripts_of(port),
            })
        osmatches: list[dict[str, Any]] = []
        os_el = host.find("os")
        if os_el is not None:
            for match in os_el.findall("osmatch"):
                classes = [
                    {"type": _clean(c.get("type", "")), "vendor": _clean(c.get("vendor", "")),
                     "osfamily": _clean(c.get("osfamily", "")), "osgen": _clean(c.get("osgen", "")),
                     "accuracy": _to_int(c.get("accuracy")) or 0}
                    for c in match.findall("osclass")
                ]
                osmatches.append({
                    "name": _clean(match.get("name", "")),
                    "accuracy": _to_int(match.get("accuracy")) or 0,
                    "line": _clean(match.get("line", "")),
                    "classes": classes,
                })
        uptime_el = host.find("uptime")
        uptime = {
            "seconds": _to_int(uptime_el.get("seconds")) if uptime_el is not None else None,
            "lastboot": _clean(uptime_el.get("lastboot", "")) if uptime_el is not None else "",
        }
        trace: list[dict[str, Any]] = []
        trace_el = host.find("trace")
        if trace_el is not None:
            for hop in trace_el.findall("hop"):
                trace.append({
                    "ttl": _to_int(hop.get("ttl")) or 0,
                    "ip": _clean(hop.get("ipaddr", "")),
                    "host": _clean(hop.get("host", "")),
                    "rtt_ms": _to_float(hop.get("rtt")),
                })
        times_el = host.find("times")
        times = {
            "srtt_ms": _to_int(times_el.get("srtt")) if times_el is not None else None,
            "rttvar_ms": _to_int(times_el.get("rttvar")) if times_el is not None else None,
        }
        primary = next(
            (a["value"] for a in addresses if a["type"] in ("ipv4", "ipv6")),
            addresses[0]["value"] if addresses else "",
        )
        hosts.append({
            "host": primary,
            "addresses": addresses,
            "hostnames": hostnames,
            "status": status,
            "ports": ports,
            "os": osmatches,
            "uptime": uptime,
            "trace": trace,
            "scripts": _scripts_of(host.find("hostscript")),
            "times": times,
        })
    runstats: dict[str, Any] = {}
    finished = root.find("runstats/finished")
    if finished is not None:
        runstats["finished"] = {
            "time": _to_int(finished.get("time")),
            "elapsed": _to_float(finished.get("elapsed")),
            "summary": _clean(finished.get("summary", "")),
            "exit": _clean(finished.get("exit", "")),
        }
    hosts_el = root.find("runstats/hosts")
    if hosts_el is not None:
        runstats["hosts"] = {
            "up": _to_int(hosts_el.get("up")) or 0,
            "down": _to_int(hosts_el.get("down")) or 0,
            "total": _to_int(hosts_el.get("total")) or 0,
        }
    scaninfo = [
        {"type": _clean(s.get("type", "")), "protocol": _clean(s.get("protocol", "")),
         "numservices": _to_int(s.get("numservices")) or 0,
         "services": _clean(s.get("services", ""))}
        for s in root.findall("scaninfo")
    ]
    return {
        "scanner": _clean(root.get("scanner", "")),
        "args": _clean(root.get("args", ""), 8192),
        "version": _clean(root.get("version", "")),
        "start": _to_int(root.get("start")),
        "startstr": _clean(root.get("startstr", "")),
        "scaninfo": scaninfo,
        "runstats": runstats,
        "hosts": hosts,
        "totals": {"hosts": len(hosts)},
    }


def _hosts_of(source: Any) -> list[dict[str, Any]]:
    """Hosts de qualquer forma aceita: dict/list/XML/-oG/-oN já parseado."""
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("host records must be dicts")
        return [dict(item) for item in source]
    if isinstance(source, dict):
        hosts = source.get("hosts")
        if not isinstance(hosts, list) or not all(isinstance(h, dict) for h in hosts):
            raise ValidationError("scan dict must contain a 'hosts' list of dicts")
        return [dict(h) for h in hosts]
    text = _require_text(source)
    stripped = text.lstrip()
    if stripped.startswith("<"):
        return _parse_nmap_xml_full(text)["hosts"]
    if "Nmap scan report for" in text:
        return parse_nmap_normal_output(text)["hosts"]
    if re.search(r"^Host:\s", text, re.MULTILINE):
        return parse_nmap_grepable(text)["hosts"]
    raise ValidationError("unrecognized Nmap export: expected XML, -oG or -oN text")


def _host_id(host: dict[str, Any]) -> str:
    """Identidade estável de um host: IP principal, hostname ou MAC."""
    host_id = str(host.get("host", "") or "")
    if host_id:
        return host_id
    for addr in host.get("addresses", []) or []:
        if isinstance(addr, dict) and addr.get("value"):
            return str(addr["value"])
    for hn in host.get("hostnames", []) or []:
        if isinstance(hn, dict) and hn.get("name"):
            return str(hn["name"])
    return ""


def _port_key(port: dict[str, Any]) -> tuple[str, int]:
    """Chave (protocolo, porta) de um registro de porta."""
    return (str(port.get("protocol", "") or ""), _to_int(port.get("port")) or 0)


def _index_hosts(hosts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Índice host-id -> host (primeira ocorrência vence)."""
    index: dict[str, dict[str, Any]] = {}
    for host in hosts:
        key = _host_id(host)
        if key and key not in index:
            index[key] = host
    return index

# ---------------------------------------------------------------------------
# Parsers de export textual (-oG e -oN)
# ---------------------------------------------------------------------------

def parse_nmap_grepable(source: Any) -> dict[str, Any]:
    """Lê saída grepable (``-oG``) do Nmap e normaliza hosts/portas.

    Aceita texto ou bytes. Cada linha ``Host:`` vira um host; a linha de
    ``Ports:`` associada lista ``porta/estado/protocolo//serviço//versão``.
    Hosts sem linha de portas ficam com a lista vazia.
    """
    text = _require_text(source, "grepable output")
    hosts: list[dict[str, Any]] = []
    by_ip: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        match = re.match(r"^Host:\s+(\S+)\s+\(([^)]*)\)\s+Status:\s+(\S+)", line)
        if match:
            ip, name, status = match.groups()
            host = by_ip.get(ip)
            if host is None:
                host = {
                    "host": ip,
                    "addresses": [{"type": "ipv4" if _IP_RE.match(ip) else "ip",
                                   "value": ip, "vendor": ""}],
                    "hostnames": ([{"name": name, "type": "user"}] if name else []),
                    "status": {"state": status.lower(), "reason": ""},
                    "ports": [], "os": [], "uptime": {"seconds": None, "lastboot": ""},
                    "trace": [], "scripts": [], "times": {"srtt_ms": None, "rttvar_ms": None},
                }
                by_ip[ip] = host
                hosts.append(host)
            else:
                host["status"] = {"state": status.lower(), "reason": ""}
            continue
        match = re.match(r"^Host:\s+(\S+)\s+\([^)]*\)\s+Ports:\s+(.*)$", line)
        if match:
            ip, ports_text = match.groups()
            host = by_ip.get(ip)
            if host is None:
                continue
            ports: list[dict[str, Any]] = []
            for entry in ports_text.split(","):
                entry = entry.strip()
                if not entry:
                    continue
                fields = entry.split("/")
                if len(fields) < 5:
                    continue
                portid = _to_int(fields[0])
                if portid is None:
                    continue
                ports.append({
                    "port": portid,
                    "protocol": fields[2].strip(),
                    "state": fields[1].strip(),
                    "reason": "",
                    "service": fields[4].strip(),
                    "product": "",
                    "version": fields[6].strip() if len(fields) > 6 else "",
                    "extrainfo": "",
                    "scripts": [],
                })
            host["ports"] = ports
    if not hosts and text.strip():
        raise ValidationError("no 'Host:' lines found in grepable output")
    return {"hosts": hosts, "totals": {"hosts": len(hosts),
                                       "ports": sum(len(h["ports"]) for h in hosts)}}


def parse_nmap_normal_output(source: Any) -> dict[str, Any]:
    """Lê saída normal (``-oN``) do Nmap e extrai hosts, portas e SO.

    Aceita texto ou bytes. Extrai relatório por host, estado, tabela de
    portas, endereço MAC/fabricante, tipo de dispositivo, SO detectado,
    estimativa de uptime e traceroute quando presentes.
    """
    text = _require_text(source, "normal output")
    hosts: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_ports = False
    in_trace = False

    def flush() -> None:
        nonlocal current
        if current is not None:
            hosts.append(current)
            current = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\n")
        report = re.match(r"^Nmap scan report for\s+(.+?)\s*(?:\(([^)]+)\))?\s*$", line)
        if report:
            flush()
            first, second = report.groups()
            if second and _IP_RE.match(second):
                hostname, ip = first, second
            elif _IP_RE.match(first):
                hostname, ip = "", first
            else:
                hostname, ip = first, ""
            current = {
                "host": ip or hostname,
                "addresses": ([{"type": "ipv4", "value": ip, "vendor": ""}] if ip else []),
                "hostnames": ([{"name": hostname, "type": "user"}] if hostname else []),
                "status": {"state": "", "reason": ""},
                "ports": [], "os": [], "uptime": {"seconds": None, "lastboot": ""},
                "trace": [], "scripts": [], "times": {"srtt_ms": None, "rttvar_ms": None},
                "device_type": "", "os_details": "",
            }
            in_ports = in_trace = False
            continue
        if current is None:
            continue
        if line.startswith("Host is up"):
            current["status"] = {"state": "up", "reason": "echo-reply"}
            in_ports = in_trace = False
            continue
        if line.startswith("Host is down"):
            current["status"] = {"state": "down", "reason": ""}
            in_ports = in_trace = False
            continue
        if line.startswith("PORT ") and "STATE" in line and "SERVICE" in line:
            in_ports = True
            in_trace = False
            continue
        if line.startswith("TRACEROUTE"):
            in_trace = True
            in_ports = False
            continue
        if in_trace:
            hop = re.match(r"^\s*(\d+)\s+([\d.]+)\s*ms\s+(\S+)", line)
            if hop:
                ttl, rtt, addr = hop.groups()
                current["trace"].append({
                    "ttl": int(ttl), "ip": addr, "host": "",
                    "rtt_ms": float(rtt),
                })
            continue
        if in_ports:
            if not line.strip() or line.startswith(("Not shown", "All ", "Nmap done")):
                in_ports = False
            else:
                port_match = re.match(
                    r"^(\d+)/(tcp|udp|sctp)\s+(\S+)\s+(\S+)\s*(.*)$", line.strip())
                if port_match:
                    portid, proto, state, service, rest = port_match.groups()
                    current["ports"].append({
                        "port": int(portid), "protocol": proto, "state": state,
                        "reason": "", "service": service, "product": "",
                        "version": rest.strip(), "extrainfo": "", "scripts": [],
                    })
                elif line.startswith((" ", "\t")):
                    continue
                else:
                    in_ports = False
            if in_ports:
                continue
        mac = re.match(r"^MAC Address:\s+([0-9A-Fa-f:]{17})(?:\s+\(([^)]*)\))?", line)
        if mac:
            value, vendor = mac.groups()
            current["addresses"].append({
                "type": "mac", "value": value.upper(),
                "vendor": vendor or "",
            })
            continue
        device = re.match(r"^Device type:\s+(.+)$", line)
        if device:
            current["device_type"] = device.group(1).strip()
            continue
        running = re.match(r"^Running:\s+(.+)$", line)
        if running:
            current["os_details"] = running.group(1).strip()
            continue
        details = re.match(r"^OS details:\s+(.+)$", line)
        if details:
            current["os_details"] = details.group(1).strip()
            current["os"] = [{"name": details.group(1).strip(), "accuracy": 0,
                              "line": "", "classes": []}]
            continue
        uptime = re.match(r"^Uptime guess:\s+([\d.]+)\s+days", line)
        if uptime:
            current["uptime"] = {
                "seconds": int(float(uptime.group(1)) * 86400),
                "lastboot": "",
            }
            continue
    flush()
    if not hosts and text.strip():
        raise ValidationError("no 'Nmap scan report for' lines found in normal output")
    return {"hosts": hosts, "totals": {"hosts": len(hosts),
                                       "ports": sum(len(h["ports"]) for h in hosts)}}


# ---------------------------------------------------------------------------
# Comparação entre varreduras
# ---------------------------------------------------------------------------

def nmap_os_fingerprint_compare(left: Any, right: Any) -> dict[str, Any]:
    """Compara fingerprints de SO entre varreduras do mesmo host.

    Aceita duas varreduras em qualquer forma aceita por ``_hosts_of``.
    Devolve por host: SO de cada lado (nome + precisão), se mudou e a
    diferença de precisão.
    """
    left_hosts = _index_hosts(_hosts_of(left))
    right_hosts = _index_hosts(_hosts_of(right))
    compared: list[dict[str, Any]] = []
    for host_id in sorted(set(left_hosts) | set(right_hosts)):
        left_host = left_hosts.get(host_id, {})
        right_host = right_hosts.get(host_id, {})
        left_os = (left_host.get("os") or [{}])[0]
        right_os = (right_host.get("os") or [{}])[0]
        left_name = str(left_os.get("name", "") or "")
        right_name = str(right_os.get("name", "") or "")
        left_acc = _to_int(left_os.get("accuracy")) or 0
        right_acc = _to_int(right_os.get("accuracy")) or 0
        compared.append({
            "host": host_id,
            "in_left": host_id in left_hosts,
            "in_right": host_id in right_hosts,
            "left_os": left_name,
            "right_os": right_name,
            "left_accuracy": left_acc,
            "right_accuracy": right_acc,
            "accuracy_delta": right_acc - left_acc,
            "changed": left_name != right_name,
        })
    return {
        "compared": compared,
        "totals": {"hosts": len(compared),
                   "changed": sum(1 for c in compared if c["changed"])},
    }


def nmap_service_drift_report(left: Any, right: Any) -> dict[str, Any]:
    """Relata mudanças de versão de serviço entre varreduras.

    Compara, por host e porta, nome do serviço, produto e versão. Portas
    que aparecem só de um lado são marcadas como adicionadas/removidas.
    """
    left_hosts = _index_hosts(_hosts_of(left))
    right_hosts = _index_hosts(_hosts_of(right))
    changes: list[dict[str, Any]] = []
    for host_id in sorted(set(left_hosts) | set(right_hosts)):
        left_ports = {_port_key(p): p for p in left_hosts.get(host_id, {}).get("ports", []) or []}
        right_ports = {_port_key(p): p for p in right_hosts.get(host_id, {}).get("ports", []) or []}
        for key in sorted(set(left_ports) | set(right_ports)):
            proto, port = key
            lp = left_ports.get(key, {})
            rp = right_ports.get(key, {})
            left_sig = (str(lp.get("service", "") or ""), str(lp.get("product", "") or ""),
                        str(lp.get("version", "") or ""))
            right_sig = (str(rp.get("service", "") or ""), str(rp.get("product", "") or ""),
                         str(rp.get("version", "") or ""))
            if key not in left_ports:
                kind = "added"
            elif key not in right_ports:
                kind = "removed"
            elif left_sig != right_sig:
                kind = "changed"
            else:
                continue
            changes.append({
                "host": host_id, "protocol": proto, "port": port, "change": kind,
                "left": {"service": left_sig[0], "product": left_sig[1], "version": left_sig[2]},
                "right": {"service": right_sig[0], "product": right_sig[1], "version": right_sig[2]},
            })
    return {
        "changes": changes,
        "totals": {"changes": len(changes),
                   "added": sum(1 for c in changes if c["change"] == "added"),
                   "removed": sum(1 for c in changes if c["change"] == "removed"),
                   "changed": sum(1 for c in changes if c["change"] == "changed")},
    }


def nmap_port_state_timeline(scans: Any) -> dict[str, Any]:
    """Monta linha do tempo de estados de porta por host.

    ``scans`` é uma lista de ``(rótulo, varredura)``; o rótulo pode ser
    data/hora ou nome da varredura. Cada entrada vira um ponto na linha
    do tempo da porta (protocolo, porta) de cada host.
    """
    if not isinstance(scans, (list, tuple)) or not scans:
        raise ValidationError("scans must be a non-empty list of (label, scan) pairs")
    timeline: dict[str, dict[tuple[str, int], list[dict[str, Any]]]] = {}
    labels: list[str] = []
    for item in scans:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValidationError("each scan must be a (label, scan) pair")
        label, scan = item
        labels.append(str(label))
        for host in _hosts_of(scan):
            host_id = _host_id(host)
            if not host_id:
                continue
            host_timeline = timeline.setdefault(host_id, {})
            for port in host.get("ports", []) or []:
                key = _port_key(port)
                host_timeline.setdefault(key, []).append({
                    "scan": str(label),
                    "state": str(port.get("state", "") or ""),
                    "service": str(port.get("service", "") or ""),
                })
    entries: list[dict[str, Any]] = []
    for host_id in sorted(timeline):
        for (proto, port), points in sorted(timeline[host_id].items()):
            states = [p["state"] for p in points]
            entries.append({
                "host": host_id, "protocol": proto, "port": port,
                "points": points,
                "changed": len(set(states)) > 1,
                "first_seen": points[0]["scan"] if points else "",
                "last_state": states[-1] if states else "",
            })
    return {
        "scans": labels,
        "timeline": entries,
        "totals": {"hosts": len(timeline), "ports": len(entries),
                   "changed": sum(1 for e in entries if e["changed"])},
    }


def nmap_scan_coverage_audit(scan: Any, inventory: Any) -> dict[str, Any]:
    """Aponta hosts do inventário que não foram cobertos pela varredura.

    ``inventory`` é uma lista de IPs/hostnames (ou dicts com chave
    ``host``/``ip``/``hostname``). Hosts do inventário sem registro na
    varredura são ``missing``; hosts varridos fora do inventário são
    ``unexpected``.
    """
    scanned = _index_hosts(_hosts_of(scan))
    wanted: list[str] = []
    if isinstance(inventory, (str, bytes)):
        wanted = [line.strip() for line in _require_text(inventory).splitlines()
                  if line.strip() and not line.strip().startswith("#")]
    elif isinstance(inventory, (list, tuple)):
        for item in inventory:
            if isinstance(item, str):
                wanted.append(item.strip())
            elif isinstance(item, dict):
                for key in ("host", "ip", "hostname", "address"):
                    if item.get(key):
                        wanted.append(str(item[key]).strip())
                        break
            else:
                raise TypeError("inventory items must be str or dict")
    else:
        raise TypeError("inventory must be text or a list")
    wanted = [w for w in wanted if w]
    if not wanted:
        raise ValidationError("inventory is empty")
    scanned_ids = set(scanned)
    missing = sorted(set(wanted) - scanned_ids)
    unexpected = sorted(scanned_ids - set(wanted))
    return {
        "missing": missing,
        "unexpected": unexpected,
        "covered": sorted(set(wanted) & scanned_ids),
        "totals": {"inventory": len(set(wanted)), "scanned": len(scanned_ids),
                   "missing": len(missing), "unexpected": len(unexpected),
                   "coverage_pct": round(100.0 * len(set(wanted) & scanned_ids) / len(set(wanted)), 2)},
    }


# ---------------------------------------------------------------------------
# Scripts NSE
# ---------------------------------------------------------------------------

def nmap_script_result_extract(source: Any) -> dict[str, Any]:
    """Extrai resultados de scripts NSE como registros estruturados.

    Aceita XML (``-oX``) ou varredura já parseada. Cada registro tem host,
    porta (ou None para hostscript), protocolo, id do script e saída.
    """
    hosts = _hosts_of(source)
    records: list[dict[str, Any]] = []
    for host in hosts:
        host_id = _host_id(host)
        for script in host.get("scripts", []) or []:
            records.append({
                "host": host_id, "port": None, "protocol": "",
                "script": str(script.get("id", "") or ""),
                "output": str(script.get("output", "") or ""),
            })
        for port in host.get("ports", []) or []:
            for script in port.get("scripts", []) or []:
                records.append({
                    "host": host_id, "port": _to_int(port.get("port")),
                    "protocol": str(port.get("protocol", "") or ""),
                    "script": str(script.get("id", "") or ""),
                    "output": str(script.get("output", "") or ""),
                })
    return {"scripts": records, "totals": {"records": len(records),
                                           "hosts": len({r["host"] for r in records}),
                                           "script_ids": len({r["script"] for r in records})}}


def nmap_vuln_script_summary(source: Any) -> dict[str, Any]:
    """Resume achados de scripts NSE da categoria vuln por host.

    Considera scripts cujo id contém ``vuln``. Um achado é marcado como
    ``vulnerable`` quando a saída menciona VULNERABLE/CVE/exploitable.
    """
    extracted = nmap_script_result_extract(source)["scripts"]
    by_host: dict[str, dict[str, Any]] = {}
    for record in extracted:
        script_id = record["script"]
        if "vuln" not in script_id.lower():
            continue
        output = record["output"]
        vulnerable = any(marker in output for marker in _VULN_MARKERS)
        entry = by_host.setdefault(record["host"], {
            "host": record["host"], "scripts": [], "vulnerable": 0, "not_vulnerable": 0,
        })
        entry["scripts"].append({
            "script": script_id, "port": record["port"],
            "protocol": record["protocol"], "vulnerable": vulnerable,
        })
        if vulnerable:
            entry["vulnerable"] += 1
        else:
            entry["not_vulnerable"] += 1
    hosts = sorted(by_host.values(), key=lambda h: (-h["vulnerable"], h["host"]))
    return {
        "hosts": hosts,
        "totals": {"hosts": len(hosts),
                   "findings": sum(len(h["scripts"]) for h in hosts),
                   "vulnerable": sum(h["vulnerable"] for h in hosts),
                   "not_vulnerable": sum(h["not_vulnerable"] for h in hosts)},
    }

# ---------------------------------------------------------------------------
# Traceroute, uptime e SO
# ---------------------------------------------------------------------------

def nmap_traceroute_path_extract(source: Any) -> dict[str, Any]:
    """Extrai caminhos de traceroute do XML do Nmap.

    Aceita XML (``-oX``) ou varredura já parseada. Cada caminho tem host
    de destino e a lista ordenada de saltos (ttl, ip, hostname, rtt).
    """
    hosts = _hosts_of(source)
    paths: list[dict[str, Any]] = []
    for host in hosts:
        trace = host.get("trace") or []
        if not trace:
            continue
        hops = sorted(trace, key=lambda h: _to_int(h.get("ttl")) or 0)
        paths.append({
            "host": _host_id(host),
            "hops": [{
                "ttl": _to_int(h.get("ttl")) or 0,
                "ip": str(h.get("ip", "") or ""),
                "host": str(h.get("host", "") or ""),
                "rtt_ms": _to_float(h.get("rtt_ms")),
            } for h in hops],
            "hop_count": len(hops),
        })
    return {"paths": paths, "totals": {"hosts": len(paths),
                                       "hops": sum(p["hop_count"] for p in paths)}}


def nmap_traceroute_topology(source: Any) -> dict[str, Any]:
    """Reconstrói topologia de saltos a partir dos traceroutes.

    Nós são IPs (saltos e destinos); arestas ligam saltos consecutivos de
    cada caminho. Devolve também o grau de cada nó e os saltos mais usados.
    """
    extracted = nmap_traceroute_path_extract(source)["paths"]
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], int] = {}
    for path in extracted:
        chain = [h["ip"] for h in path["hops"] if h["ip"]] + [path["host"]]
        chain = [c for c in chain if c]
        for node in chain:
            nodes.setdefault(node, {"ip": node, "degree": 0, "as_target": 0})
        nodes[path["host"]]["as_target"] += 1
        for left, right in zip(chain, chain[1:]):
            edges[(left, right)] = edges.get((left, right), 0) + 1
    for (left, right) in edges:
        nodes[left]["degree"] += 1
        nodes[right]["degree"] += 1
    edge_list = [{"from": a, "to": b, "paths": count}
                 for (a, b), count in sorted(edges.items())]
    node_list = sorted(nodes.values(), key=lambda n: (-n["degree"], n["ip"]))
    return {
        "nodes": node_list,
        "edges": edge_list,
        "totals": {"nodes": len(node_list), "edges": len(edge_list)},
    }


def nmap_uptime_estimate_report(source: Any) -> dict[str, Any]:
    """Resume estimativas de uptime dos hosts varridos.

    Usa o elemento ``<uptime>`` do XML (ou o palpite da saída ``-oN``).
    Hosts sem estimativa entram como ``unknown``.
    """
    hosts = _hosts_of(source)
    entries: list[dict[str, Any]] = []
    for host in hosts:
        uptime = host.get("uptime") or {}
        seconds = _to_int(uptime.get("seconds"))
        entries.append({
            "host": _host_id(host),
            "uptime_seconds": seconds,
            "uptime_days": round(seconds / 86400, 2) if seconds is not None else None,
            "lastboot": str(uptime.get("lastboot", "") or ""),
            "known": seconds is not None,
        })
    known = [e for e in entries if e["known"]]
    return {
        "hosts": sorted(entries, key=lambda e: (-(e["uptime_seconds"] or 0), e["host"])),
        "totals": {"hosts": len(entries), "known": len(known),
                   "unknown": len(entries) - len(known),
                   "max_uptime_days": max((e["uptime_days"] for e in known), default=None),
                   "min_uptime_days": min((e["uptime_days"] for e in known), default=None)},
    }


def nmap_os_confidence_report(source: Any, low_accuracy: int = _OS_LOW_ACCURACY) -> dict[str, Any]:
    """Lista SO detectados com confiança baixa ou conflitante.

    Baixa confiança: melhor ``osmatch`` com precisão abaixo de
    ``low_accuracy`` (padrão 85). Conflitante: dois ou mais matches com
    precisões próximas (diferença <= 5) e famílias diferentes.
    """
    if not isinstance(low_accuracy, int) or not 0 <= low_accuracy <= 100:
        raise ValidationError("low_accuracy must be an int between 0 and 100")
    hosts = _hosts_of(source)
    entries: list[dict[str, Any]] = []
    for host in hosts:
        matches = sorted((host.get("os") or []),
                         key=lambda m: -(_to_int(m.get("accuracy")) or 0))
        if not matches:
            entries.append({
                "host": _host_id(host), "best_os": "", "best_accuracy": 0,
                "reason": "no_os_detected", "matches": 0,
            })
            continue
        best = matches[0]
        best_acc = _to_int(best.get("accuracy")) or 0
        families = {str((m.get("classes") or [{}])[0].get("osfamily", "") or "")
                    for m in matches if m.get("classes")}
        families.discard("")
        conflicting = False
        if len(matches) > 1:
            second_acc = _to_int(matches[1].get("accuracy")) or 0
            conflicting = (best_acc - second_acc) <= 5 and len(families) > 1
        reason = ""
        if best_acc < low_accuracy:
            reason = "low_accuracy"
        elif conflicting:
            reason = "conflicting"
        if reason:
            entries.append({
                "host": _host_id(host),
                "best_os": str(best.get("name", "") or ""),
                "best_accuracy": best_acc,
                "reason": reason,
                "matches": len(matches),
            })
    return {
        "hosts": sorted(entries, key=lambda e: (e["best_accuracy"], e["host"])),
        "totals": {"flagged": len(entries),
                   "low_accuracy": sum(1 for e in entries if e["reason"] == "low_accuracy"),
                   "conflicting": sum(1 for e in entries if e["reason"] == "conflicting"),
                   "no_os_detected": sum(1 for e in entries if e["reason"] == "no_os_detected")},
    }


# ---------------------------------------------------------------------------
# Portas, serviços e banners
# ---------------------------------------------------------------------------

def nmap_filtered_port_report(source: Any) -> dict[str, Any]:
    """Inventaria portas filtradas por host para inferir firewall.

    Portas ``filtered`` (sem resposta) sugerem firewall/drop. O relatório
    traz contagem por host e a fração de portas filtradas sobre o total.
    """
    hosts = _hosts_of(source)
    entries: list[dict[str, Any]] = []
    for host in hosts:
        ports = host.get("ports", []) or []
        filtered = [p for p in ports if str(p.get("state", "") or "") == "filtered"]
        if not filtered:
            continue
        entries.append({
            "host": _host_id(host),
            "filtered_ports": [{"port": _to_int(p.get("port")), "protocol": str(p.get("protocol", "") or ""),
                                "service": str(p.get("service", "") or "")} for p in filtered],
            "filtered_count": len(filtered),
            "total_ports": len(ports),
            "filtered_pct": round(100.0 * len(filtered) / len(ports), 2) if ports else 0.0,
        })
    return {
        "hosts": sorted(entries, key=lambda e: -e["filtered_count"]),
        "totals": {"hosts": len(entries),
                   "filtered_ports": sum(e["filtered_count"] for e in entries)},
    }


def nmap_open_port_census(source: Any) -> dict[str, Any]:
    """Censo de portas abertas por serviço em toda a varredura.

    Conta quantos hosts têm cada (protocolo, porta, serviço) aberto e
    quantas portas abertas cada host tem.
    """
    hosts = _hosts_of(source)
    by_service: dict[tuple[str, int, str], dict[str, Any]] = {}
    per_host: list[dict[str, Any]] = []
    for host in hosts:
        host_id = _host_id(host)
        open_ports = [p for p in host.get("ports", []) or []
                      if str(p.get("state", "") or "") == "open"]
        per_host.append({"host": host_id, "open_count": len(open_ports)})
        for port in open_ports:
            key = (str(port.get("protocol", "") or ""), _to_int(port.get("port")) or 0,
                   str(port.get("service", "") or ""))
            entry = by_service.setdefault(key, {
                "protocol": key[0], "port": key[1], "service": key[2],
                "hosts": 0, "host_list": [],
            })
            entry["hosts"] += 1
            entry["host_list"].append(host_id)
    services = sorted(by_service.values(), key=lambda s: (-s["hosts"], s["port"]))
    return {
        "services": services,
        "per_host": sorted(per_host, key=lambda h: -h["open_count"]),
        "totals": {"hosts": len(hosts),
                   "open_ports": sum(h["open_count"] for h in per_host),
                   "distinct_services": len(services)},
    }


def _banner_of(port: dict[str, Any]) -> str:
    """Banner de um serviço: produto + versão + extrainfo."""
    parts = [str(port.get("product", "") or "").strip(),
             str(port.get("version", "") or "").strip(),
             str(port.get("extrainfo", "") or "").strip()]
    return " ".join(p for p in parts if p)


def nmap_service_banner_inventory(source: Any) -> dict[str, Any]:
    """Inventaria banners de serviço coletados pelo Nmap.

    Banner aqui é produto/versão/extrainfo do ``<service>`` de cada porta
    aberta (ou de todas as portas com produto identificado).
    """
    hosts = _hosts_of(source)
    banners: list[dict[str, Any]] = []
    for host in hosts:
        host_id = _host_id(host)
        for port in host.get("ports", []) or []:
            banner = _banner_of(port)
            if not banner:
                continue
            banners.append({
                "host": host_id,
                "port": _to_int(port.get("port")),
                "protocol": str(port.get("protocol", "") or ""),
                "service": str(port.get("service", "") or ""),
                "state": str(port.get("state", "") or ""),
                "banner": banner,
            })
    return {"banners": banners, "totals": {"banners": len(banners),
                                           "hosts": len({b["host"] for b in banners})}}


def nmap_banner_change_detect(left: Any, right: Any) -> dict[str, Any]:
    """Detecta banners que mudaram entre varreduras do mesmo serviço.

    Compara o banner (produto/versão/extrainfo) de cada (host, protocolo,
    porta) presente nas duas varreduras.
    """
    left_hosts = _index_hosts(_hosts_of(left))
    right_hosts = _index_hosts(_hosts_of(right))
    changes: list[dict[str, Any]] = []
    for host_id in sorted(set(left_hosts) | set(right_hosts)):
        left_ports = {_port_key(p): p for p in left_hosts.get(host_id, {}).get("ports", []) or []}
        right_ports = {_port_key(p): p for p in right_hosts.get(host_id, {}).get("ports", []) or []}
        for key in sorted(set(left_ports) & set(right_ports)):
            proto, port = key
            left_banner = _banner_of(left_ports[key])
            right_banner = _banner_of(right_ports[key])
            if left_banner != right_banner:
                changes.append({
                    "host": host_id, "protocol": proto, "port": port,
                    "left_banner": left_banner, "right_banner": right_banner,
                })
    return {"changes": changes, "totals": {"changes": len(changes)}}


# ---------------------------------------------------------------------------
# Metadados, timing, DNS e MAC
# ---------------------------------------------------------------------------

def nmap_discovery_method_audit(source: Any) -> dict[str, Any]:
    """Audita métodos de descoberta usados (ARP, ICMP, TCP) no XML.

    Infere o método a partir do ``reason`` do status do host
    (``arp-response``, ``echo-reply``, ``syn-ack`` etc.) e do tipo de
    varredura em ``scaninfo``. Aceita XML ou varredura já parseada.
    """
    if isinstance(source, dict) and "hosts" in source:
        scan = source
    elif isinstance(source, (str, bytes)) and _require_text(source).lstrip().startswith("<"):
        scan = _parse_nmap_xml_full(source)
    else:
        hosts = _hosts_of(source)
        scan = {"hosts": hosts, "scaninfo": [], "args": ""}
    reasons: dict[str, int] = {}
    methods: dict[str, int] = {}
    for host in scan.get("hosts", []):
        reason = str((host.get("status") or {}).get("reason", "") or "")
        reasons[reason or "unknown"] = reasons.get(reason or "unknown", 0) + 1
        if reason == "arp-response":
            method = "arp"
        elif reason in ("echo-reply", "echo-request", "timestamp-reply",
                        "netmask-reply", "address-mask-reply"):
            method = "icmp"
        elif reason in ("syn-ack", "reset", "conn-refused", "udp-response"):
            method = "tcp/udp"
        elif reason == "localhost":
            method = "localhost"
        else:
            method = "unknown"
        methods[method] = methods.get(method, 0) + 1
    scan_types = sorted({str(s.get("type", "") or "")
                         for s in scan.get("scaninfo", []) if s.get("type")})
    return {
        "methods": methods,
        "status_reasons": reasons,
        "scan_types": scan_types,
        "args": str(scan.get("args", "") or ""),
        "totals": {"hosts": len(scan.get("hosts", []))},
    }


def nmap_scan_metadata_audit(source: Any) -> dict[str, Any]:
    """Valida metadados da varredura (alvo, timing, data, versão).

    Aceita XML (``-oX``) ou varredura já parseada. Aponta problemas como
    falta de versão do scanner, alvo ausente nos argumentos, data ausente
    e contagem de hosts divergente do ``runstats``.
    """
    if isinstance(source, dict) and "hosts" in source:
        scan = source
    elif isinstance(source, (str, bytes)) and _require_text(source).lstrip().startswith("<"):
        scan = _parse_nmap_xml_full(source)
    else:
        raise ValidationError("scan metadata audit requires Nmap XML or a parsed scan dict")
    issues: list[str] = []
    if not scan.get("scanner"):
        issues.append("MISSING_SCANNER")
    if not scan.get("version"):
        issues.append("MISSING_VERSION")
    if not scan.get("args"):
        issues.append("MISSING_ARGS")
    if scan.get("start") is None:
        issues.append("MISSING_START_TIME")
    runstats = scan.get("runstats") or {}
    stats_hosts = (runstats.get("hosts") or {}).get("total")
    if stats_hosts is not None and stats_hosts != len(scan.get("hosts", [])):
        issues.append("HOST_COUNT_MISMATCH")
    finished = runstats.get("finished") or {}
    return {
        "valid": not issues,
        "issues": issues,
        "scanner": str(scan.get("scanner", "") or ""),
        "version": str(scan.get("version", "") or ""),
        "args": str(scan.get("args", "") or ""),
        "start": scan.get("start"),
        "startstr": str(scan.get("startstr", "") or ""),
        "elapsed": finished.get("elapsed"),
        "hosts_up": (runstats.get("hosts") or {}).get("up"),
        "hosts_down": (runstats.get("hosts") or {}).get("down"),
        "hosts_total": stats_hosts,
        "hosts_parsed": len(scan.get("hosts", [])),
    }


def nmap_timing_template_report(source: Any) -> dict[str, Any]:
    """Resume templates de timing e duração por varredura.

    Extrai ``-T0``..``-T5`` dos argumentos, a duração total do
    ``runstats`` e o RTT médio por host (``<times>``).
    """
    if isinstance(source, dict) and "hosts" in source:
        scan = source
    elif isinstance(source, (str, bytes)) and _require_text(source).lstrip().startswith("<"):
        scan = _parse_nmap_xml_full(source)
    else:
        raise ValidationError("timing report requires Nmap XML or a parsed scan dict")
    args = str(scan.get("args", "") or "")
    template = None
    match = re.search(r"-T([0-5])\b", args)
    if match:
        template = f"T{match.group(1)}"
    finished = (scan.get("runstats") or {}).get("finished") or {}
    elapsed = _to_float(finished.get("elapsed"))
    srtts = [(_to_int((h.get("times") or {}).get("srtt_ms")) or 0)
             for h in scan.get("hosts", [])]
    srtts = [s for s in srtts if s]
    return {
        "timing_template": template,
        "elapsed_seconds": elapsed,
        "scan_types": sorted({str(s.get("type", "") or "")
                              for s in scan.get("scaninfo", []) if s.get("type")}),
        "hosts_with_rtt": len(srtts),
        "avg_srtt_ms": round(sum(srtts) / len(srtts), 2) if srtts else None,
        "max_srtt_ms": max(srtts) if srtts else None,
        "totals": {"hosts": len(scan.get("hosts", []))},
    }


def nmap_dns_resolution_report(source: Any) -> dict[str, Any]:
    """Lista hostnames resolvidos durante a varredura e falhas.

    Resolvido: host com ao menos um hostname (tipo ``user`` ou ``PTR``).
    Não resolvido: host só com IP. Aceita XML ou varredura já parseada.
    """
    hosts = _hosts_of(source)
    resolved: list[dict[str, Any]] = []
    unresolved: list[str] = []
    for host in hosts:
        host_id = _host_id(host)
        names = host.get("hostnames") or []
        if names:
            resolved.append({
                "host": host_id,
                "names": [{"name": str(n.get("name", "") or ""),
                           "type": str(n.get("type", "") or "")} for n in names],
            })
        else:
            unresolved.append(host_id)
    return {
        "resolved": resolved,
        "unresolved": unresolved,
        "totals": {"hosts": len(hosts), "resolved": len(resolved),
                   "unresolved": len(unresolved)},
    }


def nmap_mac_vendor_report(source: Any) -> dict[str, Any]:
    """Resume fabricantes (OUI) dos hosts descobertos por ARP.

    Usa o atributo ``vendor`` do endereço MAC no XML (ou da saída ``-oN``).
    O OUI é derivado dos 3 primeiros octetos do MAC.
    """
    hosts = _hosts_of(source)
    vendors: dict[str, dict[str, Any]] = {}
    no_vendor: list[str] = []
    for host in hosts:
        host_id = _host_id(host)
        for addr in host.get("addresses", []) or []:
            if str(addr.get("type", "") or "").lower() != "mac":
                continue
            mac = str(addr.get("value", "") or "").upper()
            vendor = str(addr.get("vendor", "") or "")
            oui = ":".join(mac.split(":")[:3]) if _MAC_RE.match(mac) else ""
            if not vendor:
                no_vendor.append(host_id)
                continue
            entry = vendors.setdefault(vendor, {"vendor": vendor, "ouis": set(), "hosts": 0})
            if oui:
                entry["ouis"].add(oui)
            entry["hosts"] += 1
    result = [{
        "vendor": v["vendor"], "ouis": sorted(v["ouis"]), "hosts": v["hosts"],
    } for v in sorted(vendors.values(), key=lambda v: (-v["hosts"], v["vendor"]))]
    return {
        "vendors": result,
        "without_vendor": sorted(set(no_vendor)),
        "totals": {"vendors": len(result),
                   "hosts_with_mac": sum(v["hosts"] for v in result) + len(set(no_vendor))},
    }

# ---------------------------------------------------------------------------
# Extração de scripts NSE específicos
# ---------------------------------------------------------------------------

def _script_records(source: Any, script_id: str) -> list[dict[str, Any]]:
    """Registros de um script NSE específico (id exato)."""
    extracted = nmap_script_result_extract(source)["scripts"]
    return [r for r in extracted if r["script"] == script_id]


def _kv_lines(output: str) -> dict[str, str]:
    """Linhas ``Chave: valor`` da saída de um script, com chaves minúsculas."""
    fields: dict[str, str] = {}
    for line in output.splitlines():
        match = re.match(r"^\s*([^:|]+):\s*(.+?)\s*$", line)
        if match:
            fields[match.group(1).strip().lower()] = match.group(2).strip()
    return fields


def nmap_ssl_cert_extract(source: Any) -> dict[str, Any]:
    """Extrai certificados do script ssl-cert como registros.

    Campos: subject, issuer, validade (not before/after), algoritmo de
    assinatura, chave pública (tipo/bits) e fingerprints MD5/SHA-1/SHA-256
    quando presentes na saída.
    """
    records: list[dict[str, Any]] = []
    for record in _script_records(source, "ssl-cert"):
        fields = _kv_lines(record["output"])
        md5 = re.search(r"\bmd5:\s*([0-9A-Fa-f: ]+)", record["output"], re.IGNORECASE)
        sha1 = re.search(r"\bsha-1:\s*([0-9A-Fa-f: ]+)", record["output"], re.IGNORECASE)
        sha256 = re.search(r"\bsha-256:\s*([0-9A-Fa-f: ]+)", record["output"], re.IGNORECASE)
        records.append({
            "host": record["host"],
            "port": record["port"],
            "protocol": record["protocol"],
            "subject": fields.get("subject", ""),
            "issuer": fields.get("issuer", ""),
            "not_before": fields.get("not valid before", ""),
            "not_after": fields.get("not valid after", ""),
            "signature_algorithm": fields.get("signature algorithm", ""),
            "public_key": fields.get("public key type", "") or fields.get("public key", ""),
            "public_key_bits": fields.get("public key bits", ""),
            "md5": (md5.group(1).strip() if md5 else ""),
            "sha1": (sha1.group(1).strip() if sha1 else ""),
            "sha256": (sha256.group(1).strip() if sha256 else ""),
        })
    return {"certificates": records, "totals": {"certificates": len(records),
                                                "hosts": len({r["host"] for r in records})}}


def nmap_http_title_inventory(source: Any) -> dict[str, Any]:
    """Inventaria títulos HTTP coletados pelo script http-title."""
    titles: list[dict[str, Any]] = []
    for record in _script_records(source, "http-title"):
        output = record["output"].strip()
        titles.append({
            "host": record["host"],
            "port": record["port"],
            "protocol": record["protocol"],
            "title": output,
        })
    return {"titles": titles, "totals": {"titles": len(titles),
                                         "hosts": len({t["host"] for t in titles})}}


def nmap_smb_signing_report(source: Any) -> dict[str, Any]:
    """Resume exigência de assinatura SMB (smb-security-mode) por host.

    Classifica cada host como ``required``, ``disabled`` ou ``unknown``
    a partir do campo ``message_signing`` da saída do script.
    """
    entries: list[dict[str, Any]] = []
    for record in _script_records(source, "smb-security-mode"):
        fields = _kv_lines(record["output"])
        signing = fields.get("message_signing", "").lower()
        if "required" in signing:
            status = "required"
        elif "disabled" in signing or "not required" in signing:
            status = "disabled"
        else:
            status = "unknown"
        entries.append({
            "host": record["host"],
            "port": record["port"],
            "protocol": record["protocol"],
            "message_signing": fields.get("message_signing", ""),
            "status": status,
            "account_used": fields.get("account_used", ""),
        })
    return {
        "hosts": sorted(entries, key=lambda e: e["host"]),
        "totals": {"hosts": len(entries),
                   "required": sum(1 for e in entries if e["status"] == "required"),
                   "disabled": sum(1 for e in entries if e["status"] == "disabled"),
                   "unknown": sum(1 for e in entries if e["status"] == "unknown")},
    }


def nmap_ssh_hostkey_inventory(source: Any) -> dict[str, Any]:
    """Inventaria chaves de host SSH vistas pelo script ssh-hostkey.

    Cada registro tem tipo da chave, bits e fingerprint, por host/porta.
    """
    keys: list[dict[str, Any]] = []
    for record in _script_records(source, "ssh-hostkey"):
        for line in record["output"].splitlines():
            match = re.match(
                r"^\s*(\d+)\s+([0-9A-Fa-f:]{16,})\s+\((\S+)\)\s*$", line.strip())
            if match:
                bits, fingerprint, key_type = match.groups()
                keys.append({
                    "host": record["host"],
                    "port": record["port"],
                    "protocol": record["protocol"],
                    "bits": int(bits),
                    "fingerprint": fingerprint,
                    "key_type": key_type,
                })
                continue
            match = re.match(r"^\s*(\S+)\s+([0-9A-Fa-f:]{16,})\s*$", line.strip())
            if match:
                key_type, fingerprint = match.groups()
                keys.append({
                    "host": record["host"],
                    "port": record["port"],
                    "protocol": record["protocol"],
                    "bits": None,
                    "fingerprint": fingerprint,
                    "key_type": key_type,
                })
    return {"keys": keys, "totals": {"keys": len(keys),
                                     "hosts": len({k["host"] for k in keys}),
                                     "fingerprints": len({k["fingerprint"] for k in keys})}}
