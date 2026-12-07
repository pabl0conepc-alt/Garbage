"""Rede local — lote H01 (grupo H — rede e segurança operacional).

Parsers e auditorias offline sobre exports fornecidos pelo operador
(`ip addr`, `ip route`, `ss`, `/proc/net/*`, `ip neigh`, `ip link`)
e sobre anúncios locais (mDNS, SSDP, NetBIOS) já coletados.

Tudo é somente leitura e offline: nenhuma rede é acessada, nada é
executado e nada é alterado no host. As funções recebem texto de
export, listas de observações ou dicts e devolvem dicts.

Limitação LGPD: este módulo só analisa a rede local do próprio
operador (hosts sob sua responsabilidade). Endereços MAC/IP e
nomes de host aqui são dados de infraestrutura local, não dados
de terceiros; nada aqui identifica pessoas nem serve para doxxing.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 8 * 1024 * 1024
_MAX_ITEMS = 10000

_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}
_UDP_STATES = {"01": "ESTABLISHED", "07": "UNCONNECTED"}

# OUI (3 primeiros octetos) de fabricantes comuns, para censo local.
# Base mínima embutida; o operador pode passar uma base própria.
_OUI_DB = {
    "00:1A:2B": "Intel", "00:1B:21": "Intel", "00:1E:67": "Intel",
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
    "00:1B:44": "Cisco", "00:1D:45": "Cisco", "00:23:04": "Cisco",
    "00:1A:8A": "Apple", "00:1F:5B": "Apple", "00:25:00": "Apple",
    "00:1C:B3": "Apple", "F0:18:98": "Apple", "A4:5E:60": "Apple",
    "00:1A:11": "Samsung", "00:12:FB": "Samsung", "E4:7D:BD": "Samsung",
    "00:18:82": "Huawei", "00:1E:10": "Huawei", "0C:96:BF": "Huawei",
    "00:14:22": "Dell", "00:1E:C9": "Dell", "F8:BC:12": "Dell",
    "00:1A:4B": "HP", "00:1E:0B": "HP", "3C:D9:2B": "HP",
    "00:1D:0F": "TP-Link", "14:CC:20": "TP-Link", "50:C7:BF": "TP-Link",
    "00:E0:4C": "Realtek", "52:54:00": "QEMU/KVM", "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:1A:7D": "Xiaomi", "64:CC:2E": "Xiaomi", "7C:1D:D9": "Xiaomi",
    "00:FC:8B": "Amazon", "44:65:0D": "Amazon", "F0:27:2D": "Amazon",
    "00:1A:8A": "Apple", "3C:5A:B4": "Google", "F4:F5:D8": "Google",
    "00:15:5D": "Microsoft", "00:03:FF": "Microsoft",
    "00:1F:33": "Netgear", "A0:21:B7": "Netgear", "2C:30:33": "Netgear",
    "00:1D:60": "Asus", "10:BF:48": "Asus", "04:92:26": "Asus",
    "00:1F:16": "Lenovo", "00:26:2D": "Lenovo", "54:EE:75": "Lenovo",
    "00:22:68": "Hon Hai (Foxconn)", "00:25:36": "Murata",
    "24:6F:28": "Espressif", "24:0A:C4": "Espressif",
    "00:0D:B9": "PC Engines", "00:0D:3A": "Microsemi",
}

__all__ = [
    "parse_ip_addr_export",
    "parse_ip_route_export",
    "parse_ss_export",
    "parse_proc_net_tcp",
    "parse_proc_net_udp",
    "parse_proc_net_dev",
    "parse_proc_net_wireless",
    "parse_ip_neigh_export",
    "parse_ip_link_export",
    "inventory_listening_ports",
    "unexpected_listener_report",
    "listening_port_baseline_compare",
    "interface_inventory",
    "interface_mtu_audit",
    "promiscuous_interface_detect",
    "duplicate_ip_detect",
    "mac_vendor_census",
    "unknown_mac_report",
    "mac_flapping_detect",
    "gratuitous_arp_detect",
    "subnet_inventory",
    "subnet_overlap_detect",
    "gateway_audit",
    "route_anomaly_detect",
    "ipv6_neighbor_audit",
    "rogue_ipv6_router_detect",
    "mdns_inventory",
    "ssdp_device_inventory",
    "netbios_name_inventory",
]


# ---------------------------------------------------------------------------
# Validação e normalização


def _require_text(value: Any, what: str = "o texto") -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def _require_list(value: Any, what: str = "a lista") -> list:
    """Valida que a entrada é uma lista dentro do limite."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _normalize_mac(value: Any) -> str | None:
    """Normaliza um MAC para maiúsculas com ':' ou devolve None."""
    if value is None:
        return None
    text = re.sub(r"[^0-9A-Fa-f]", "", str(value))
    if len(text) != 12:
        return None
    return ":".join(text[i:i + 2] for i in range(0, 12, 2)).upper()


def _split_host_port(value: str) -> tuple[str, int | None]:
    """Separa ``host:porta`` tratando IPv6 entre colchetes e ``*``."""
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end >= 0:
            host = value[1:end]
            rest = value[end + 1:]
            port = rest[1:] if rest.startswith(":") else None
            return host, int(port) if port and port.isdigit() else None
    if value.count(":") > 1:
        host, _, port = value.rpartition(":")
        return host, int(port) if port.isdigit() else None
    host, sep, port = value.rpartition(":")
    if not sep:
        return value, None
    return host, int(port) if port.isdigit() else None


def _hex_ip_port(value: str) -> tuple[str, int | None]:
    """Decodifica ``IP:PORTA`` em hexadecimal de /proc/net/tcp|udp."""
    if ":" not in value:
        return value, None
    ip_hex, port_hex = value.split(":", 1)
    try:
        port = int(port_hex, 16)
    except ValueError:
        port = None
    try:
        raw = bytes.fromhex(ip_hex)
    except ValueError:
        return ip_hex, port
    if len(raw) == 4:
        return ".".join(str(b) for b in reversed(raw)), port
    if len(raw) == 16:
        groups = [raw[i:i + 2] for i in range(0, 16, 2)]
        # /proc/net/tcp6 grava cada grupo de 4 bytes em little-endian.
        words = []
        for i in range(0, 16, 4):
            words.append(raw[i + 3:i + 4].hex() + raw[i + 2:i + 3].hex()
                         + raw[i + 1:i + 2].hex() + raw[i:i + 1].hex())
        return ":".join(w.lstrip("0") or "0" for w in words), port
    return ip_hex, port


def _interfaces_from(value: Any) -> list[dict[str, Any]]:
    """Aceita texto de `ip link`/`ip addr` ou lista de interfaces."""
    if isinstance(value, str):
        parsed = parse_ip_link_export(value)
        return parsed["interfaces"]
    if isinstance(value, (list, tuple)):
        return [i for i in value if isinstance(i, dict)]
    raise ValidationError("esperava texto de export ou lista de interfaces")


def _neighbors_from(value: Any) -> list[dict[str, Any]]:
    """Aceita texto de `ip neigh` ou lista de vizinhos."""
    if isinstance(value, str):
        return parse_ip_neigh_export(value)["neighbors"]
    if isinstance(value, (list, tuple)):
        return [n for n in value if isinstance(n, dict)]
    raise ValidationError("esperava texto de export ou lista de vizinhos")


def _routes_from(value: Any) -> list[dict[str, Any]]:
    """Aceita texto de `ip route` ou lista de rotas."""
    if isinstance(value, str):
        return parse_ip_route_export(value)["routes"]
    if isinstance(value, (list, tuple)):
        return [r for r in value if isinstance(r, dict)]
    raise ValidationError("esperava texto de export ou lista de rotas")


# ---------------------------------------------------------------------------
# Parsers de exports


_IP_ADDR_IFACE_RE = re.compile(
    r"^(\d+):\s+([\w.@\-]+):\s+<([^>]*)>\s+mtu\s+(\d+).*?state\s+(\w+)",
    re.IGNORECASE)


def parse_ip_addr_export(text: Any) -> dict[str, Any]:
    """Lê export de `ip addr` e inventaria interfaces, MACs e IPs.

    Extrai índice, nome, flags, MTU, estado, endereço MAC e os
    endereços IPv4/IPv6 com prefixo, broadcast e escopo.
    """
    text = _require_text(text, "o export de ip addr")
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _IP_ADDR_IFACE_RE.match(line)
        if match and not line.startswith(("inet", "link/")):
            current = {
                "index": int(match.group(1)), "name": match.group(2),
                "flags": [f for f in match.group(3).split(",") if f],
                "mtu": int(match.group(4)), "state": match.group(5),
                "mac": None, "addresses": [],
            }
            interfaces.append(current)
            continue
        if current is None:
            continue
        if line.startswith("link/"):
            mac_match = re.search(
                r"link/(?:ether|loopback)\s+([0-9A-Fa-f:]{17})", line)
            if mac_match:
                current["mac"] = _normalize_mac(mac_match.group(1))
            continue
        inet_match = re.match(
            r"inet6?\s+(\S+).*?\bscope\s+(\w+)", line)
        if inet_match:
            address, _, prefix = inet_match.group(1).partition("/")
            broadcast = None
            brd = re.search(r"\bbrd\s+(\S+)", line)
            if brd:
                broadcast = brd.group(1)
            current["addresses"].append({
                "family": "ipv6" if line.startswith("inet6") else "ipv4",
                "address": address,
                "prefix": int(prefix) if prefix.isdigit() else None,
                "scope": inet_match.group(2),
                "broadcast": broadcast,
            })
    return {"interfaces": interfaces, "interface_count": len(interfaces),
            "addresses": [a for i in interfaces for a in i["addresses"]]}


def parse_ip_route_export(text: Any) -> dict[str, Any]:
    """Lê export de `ip route` e inventaria rotas e gateways.

    Extrai destino (rede ou ``default``), gateway, dispositivo,
    protocolo, métrica, origem e escopo de cada rota.
    """
    text = _require_text(text, "o export de ip route")
    routes: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        route: dict[str, Any] = {"destination": tokens[0], "raw": line}
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if tok == "via" and nxt:
                route["gateway"] = nxt
                i += 2
            elif tok == "dev" and nxt:
                route["device"] = nxt
                i += 2
            elif tok == "proto" and nxt:
                route["protocol"] = nxt
                i += 2
            elif tok == "metric" and nxt:
                try:
                    route["metric"] = int(nxt)
                except ValueError:
                    route["metric"] = nxt
                i += 2
            elif tok == "src" and nxt:
                route["src"] = nxt
                i += 2
            elif tok == "scope" and nxt:
                route["scope"] = nxt
                i += 2
            elif tok == "table" and nxt:
                route["table"] = nxt
                i += 2
            else:
                i += 1
        routes.append(route)
    defaults = [r for r in routes if r["destination"] == "default"]
    return {"routes": routes, "route_count": len(routes),
            "default_gateways": [r.get("gateway") for r in defaults
                                 if r.get("gateway")]}


_SS_PROCESS_RE = re.compile(r'\(\("([^"]+)",pid=(\d+),fd=(\d+)\)\)')


def parse_ss_export(text: Any) -> dict[str, Any]:
    """Lê export de `ss -tulpn` e lista sockets em escuta com processo.

    Extrai protocolo, estado, endereço/porta local e remoto e o
    processo dono (nome e PID) quando presente.
    """
    text = _require_text(text, "o export de ss")
    sockets: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid"):
            continue
        tokens = line.split()
        if len(tokens) < 5:
            continue
        protocol, state = tokens[0], tokens[1]
        local_host, local_port = _split_host_port(tokens[4])
        peer_host, peer_port = (None, None)
        if len(tokens) > 5:
            peer_host, peer_port = _split_host_port(tokens[5])
        process = pid = None
        proc_match = _SS_PROCESS_RE.search(line)
        if proc_match:
            process, pid = proc_match.group(1), int(proc_match.group(2))
        sockets.append({
            "protocol": protocol, "state": state,
            "local_address": local_host, "local_port": local_port,
            "peer_address": peer_host, "peer_port": peer_port,
            "process": process, "pid": pid, "raw": line,
        })
    return {"sockets": sockets, "socket_count": len(sockets),
            "listening": [s for s in sockets if s["state"] == "LISTEN"]}


def _parse_proc_net(text: Any, what: str,
                    states: dict[str, str]) -> dict[str, Any]:
    """Parser comum de /proc/net/tcp e /proc/net/udp exportados."""
    text = _require_text(text, f"o export de {what}")
    entries: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("sl"):
            continue
        tokens = line.split()
        if len(tokens) < 10:
            continue
        local_host, local_port = _hex_ip_port(tokens[1])
        remote_host, remote_port = _hex_ip_port(tokens[2])
        state_hex = tokens[3].upper()
        try:
            uid = int(tokens[7])
        except (ValueError, IndexError):
            uid = None
        try:
            inode = int(tokens[9])
        except (ValueError, IndexError):
            inode = None
        entries.append({
            "local_address": local_host, "local_port": local_port,
            "remote_address": remote_host, "remote_port": remote_port,
            "state": states.get(state_hex, f"UNKNOWN_{state_hex}"),
            "state_hex": state_hex, "uid": uid, "inode": inode,
        })
    return {"entries": entries, "entry_count": len(entries)}


def parse_proc_net_tcp(text: Any) -> dict[str, Any]:
    """Lê `/proc/net/tcp` exportado e lista conexões TCP do host.

    Decodifica os endereços hexadecimais (little-endian) e o
    estado da conexão (LISTEN, ESTABLISHED, TIME_WAIT etc.).
    """
    return _parse_proc_net(text, "/proc/net/tcp", _TCP_STATES)


def parse_proc_net_udp(text: Any) -> dict[str, Any]:
    """Lê `/proc/net/udp` exportado e lista sockets UDP do host.

    Decodifica os endereços hexadecimais e o estado do socket
    (ESTABLISHED ou UNCONNECTED).
    """
    return _parse_proc_net(text, "/proc/net/udp", _UDP_STATES)


def parse_proc_net_dev(text: Any) -> dict[str, Any]:
    """Lê `/proc/net/dev` exportado e resume contadores por interface.

    Extrai bytes/pacotes/erros/descartes de recepção e transmissão
    por interface.
    """
    text = _require_text(text, "o export de /proc/net/dev")
    interfaces: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line or line.startswith(("Inter-", "face")):
            continue
        name, _, rest = line.partition(":")
        fields = rest.split()
        if len(fields) < 16:
            continue
        try:
            numbers = [int(f) for f in fields[:16]]
        except ValueError:
            continue
        interfaces.append({
            "name": name.strip(),
            "rx_bytes": numbers[0], "rx_packets": numbers[1],
            "rx_errors": numbers[2], "rx_dropped": numbers[3],
            "tx_bytes": numbers[8], "tx_packets": numbers[9],
            "tx_errors": numbers[10], "tx_dropped": numbers[11],
        })
    return {"interfaces": interfaces, "interface_count": len(interfaces),
            "total_rx_bytes": sum(i["rx_bytes"] for i in interfaces),
            "total_tx_bytes": sum(i["tx_bytes"] for i in interfaces)}


def parse_proc_net_wireless(text: Any) -> dict[str, Any]:
    """Lê `/proc/net/wireless` exportado e resume sinal por interface.

    Extrai status, qualidade do link, nível de sinal e de ruído
    (dBm) e pacotes descartados/errados por interface.
    """
    text = _require_text(text, "o export de /proc/net/wireless")
    interfaces: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line or line.startswith(("Inter-", "face")):
            continue
        name, _, rest = line.partition(":")
        fields = rest.split()
        if len(fields) < 8:
            continue
        try:
            status = int(fields[0], 16)
            link = int(fields[1].rstrip("."))
            level = int(fields[2])
            noise = int(fields[3])
            discarded = int(fields[5])
            missed = int(fields[7])
        except ValueError:
            continue
        interfaces.append({
            "name": name.strip(), "status": status, "link_quality": link,
            "signal_level_dbm": level, "noise_level_dbm": noise,
            "discarded_packets": discarded, "missed_beacons": missed,
        })
    return {"interfaces": interfaces, "interface_count": len(interfaces)}


def parse_ip_neigh_export(text: Any) -> dict[str, Any]:
    """Lê export de `ip neigh` e inventaria vizinhos ARP/NDP.

    Extrai IP, dispositivo, MAC, estado (REACHABLE, STALE,
    FAILED...) e o sinalizador de roteador IPv6.
    """
    text = _require_text(text, "o export de ip neigh")
    neighbors: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        neighbor: dict[str, Any] = {"ip": tokens[0], "raw": line}
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if tok == "dev" and nxt:
                neighbor["device"] = nxt
                i += 2
            elif tok == "lladdr" and nxt:
                neighbor["mac"] = _normalize_mac(nxt)
                i += 2
            elif tok == "router":
                neighbor["router"] = True
                i += 1
            elif tok in ("REACHABLE", "STALE", "DELAY", "PROBE", "FAILED",
                         "INCOMPLETE", "PERMANENT", "NOARP"):
                neighbor["state"] = tok
                i += 1
            else:
                i += 1
        neighbor.setdefault("state", "UNKNOWN")
        neighbor.setdefault("router", False)
        neighbors.append(neighbor)
    return {"neighbors": neighbors, "neighbor_count": len(neighbors)}


def parse_ip_link_export(text: Any) -> dict[str, Any]:
    """Lê export de `ip link` e audita estado, MTU e modo promíscuo.

    Extrai índice, nome, flags, MTU, estado operacional e MAC de
    cada interface, com o sinalizador ``promiscuous``.
    """
    text = _require_text(text, "o export de ip link")
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _IP_ADDR_IFACE_RE.match(line)
        if match:
            flags = [f for f in match.group(3).split(",") if f]
            current = {
                "index": int(match.group(1)), "name": match.group(2),
                "flags": flags, "mtu": int(match.group(4)),
                "state": match.group(5),
                "promiscuous": "PROMISC" in flags,
                "mac": None, "addresses": [],
            }
            interfaces.append(current)
            continue
        if current is None:
            continue
        mac_match = re.search(r"link/(?:ether|loopback)\s+([0-9A-Fa-f:]{17})",
                              line)
        if mac_match:
            current["mac"] = _normalize_mac(mac_match.group(1))
    return {"interfaces": interfaces, "interface_count": len(interfaces)}


# ---------------------------------------------------------------------------
# Listeners e interfaces


_NETSTAT_RE = re.compile(
    r"^(tcp|tcp6|udp|udp6)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)"
    r"(?:\s+(\d+)/(\S+))?")


def _parse_netstat_line(line: str) -> dict[str, Any] | None:
    """Converte uma linha de netstat em socket normalizado."""
    match = _NETSTAT_RE.match(line.strip())
    if not match:
        return None
    protocol, local, _peer, state, pid, process = match.groups()
    local_host, local_port = _split_host_port(local)
    return {"protocol": protocol.replace("6", ""), "state": state,
            "local_address": local_host, "local_port": local_port,
            "peer_address": None, "peer_port": None,
            "process": process, "pid": int(pid) if pid else None}


def inventory_listening_ports(exports: Any) -> dict[str, Any]:
    """Consolida portas em escuta a partir de exports de ss/netstat.

    Aceita uma lista de exports — cada item é texto (tratado como
    ss) ou dict ``{"source": "ss"|"netstat", "text": ...}`` — e
    deduplica por (protocolo, endereço, porta), guardando as fontes.
    """
    exports = _require_list(exports, "os exports")
    by_key: dict[tuple, dict[str, Any]] = {}
    for item in exports:
        if isinstance(item, str):
            source, text = "ss", item
        elif isinstance(item, dict) and isinstance(item.get("text"), str):
            source, text = item.get("source", "ss"), item["text"]
        else:
            raise ValidationError(
                "cada export precisa ser texto ou dict com 'text'")
        sockets: list[dict[str, Any]] = []
        if str(source).lower() == "netstat":
            for line in text.splitlines():
                parsed = _parse_netstat_line(line)
                if parsed:
                    sockets.append(parsed)
        else:
            sockets = parse_ss_export(text)["sockets"]
        for sock in sockets:
            if sock.get("state") != "LISTEN":
                continue
            key = (str(sock.get("protocol") or "").lower(),
                   str(sock.get("local_address") or ""),
                   sock.get("local_port"))
            entry = by_key.setdefault(key, {**sock, "sources": []})
            if source not in entry["sources"]:
                entry["sources"].append(source)
    listeners = sorted(by_key.values(),
                       key=lambda s: (str(s.get("protocol") or ""),
                                      s.get("local_port") or 0))
    return {"listeners": listeners, "listener_count": len(listeners)}


def _expected_key(expected: Any) -> tuple | None:
    """Normaliza um item de lista de serviços esperados."""
    if isinstance(expected, int):
        return (expected, None, None)
    if isinstance(expected, dict):
        port = expected.get("port") or expected.get("local_port")
        if port is None:
            return None
        try:
            port = int(port)
        except (TypeError, ValueError):
            return None
        protocol = str(expected.get("protocol") or "").lower() or None
        process = expected.get("process")
        return (port, protocol, process)
    return None


def unexpected_listener_report(listeners: Any, expected: Any) -> dict[str, Any]:
    """Aponta listeners fora da lista de serviços esperados do operador.

    ``expected`` é uma lista de portas (int) ou dicts com
    ``port``/``protocol``/``process``. Um listener casa quando a
    porta bate e, se informados, protocolo e processo também batem.
    """
    listeners = _require_list(listeners, "os listeners")
    expected = _require_list(expected, "os serviços esperados")
    expected_keys = [k for k in (_expected_key(e) for e in expected) if k]
    unexpected: list[dict[str, Any]] = []
    for listener in listeners:
        if not isinstance(listener, dict):
            raise ValidationError("cada listener precisa ser um dicionário")
        port = listener.get("local_port")
        protocol = str(listener.get("protocol") or "").lower() or None
        process = listener.get("process")
        matched = False
        for exp_port, exp_proto, exp_proc in expected_keys:
            if port != exp_port:
                continue
            if exp_proto and protocol != exp_proto:
                continue
            if exp_proc and process != exp_proc:
                continue
            matched = True
            break
        if not matched:
            unexpected.append(listener)
    return {"unexpected": unexpected, "unexpected_count": len(unexpected),
            "listener_count": len(listeners)}


def listening_port_baseline_compare(current: Any,
                                    baseline: Any) -> dict[str, Any]:
    """Compara listeners atuais com baseline salvo e lista diferenças.

    A chave é (protocolo, endereço, porta). Relata adicionados,
    removidos e alterados (mesma porta, processo diferente).
    """
    current = _require_list(current, "os listeners atuais")
    baseline = _require_list(baseline, "o baseline")

    def index(items: list) -> dict[tuple, dict[str, Any]]:
        out: dict[tuple, dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                raise ValidationError(
                    "cada listener precisa ser um dicionário")
            key = (str(item.get("protocol") or "").lower(),
                   str(item.get("local_address") or ""),
                   item.get("local_port"))
            out[key] = item
        return out

    current_index = index(current)
    baseline_index = index(baseline)
    added = [current_index[k] for k in current_index if k not in baseline_index]
    removed = [baseline_index[k] for k in baseline_index if k not in current_index]
    changed = []
    for key in current_index:
        if key in baseline_index:
            old = baseline_index[key]
            new = current_index[key]
            if old.get("process") != new.get("process"):
                changed.append({"listener": new, "old_process": old.get("process"),
                                "new_process": new.get("process")})
    return {"added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed)}


def interface_inventory(ip_addr_text: Any,
                        ip_link_text: Any = None) -> dict[str, Any]:
    """Inventário de interfaces com MAC, MTU, estado e endereços.

    Combina o export de `ip addr` (endereços) com o de `ip link`
    (flags e modo promíscuo), quando fornecido.
    """
    addr = parse_ip_addr_export(ip_addr_text)
    interfaces = addr["interfaces"]
    if ip_link_text is not None:
        link = parse_ip_link_export(ip_link_text)
        link_by_name = {i["name"]: i for i in link["interfaces"]}
        for iface in interfaces:
            extra = link_by_name.get(iface["name"])
            if extra:
                iface["promiscuous"] = extra.get("promiscuous", False)
                iface["flags"] = extra.get("flags", iface["flags"])
                iface["mtu"] = extra.get("mtu", iface["mtu"])
                if iface.get("mac") is None:
                    iface["mac"] = extra.get("mac")
    for iface in interfaces:
        iface.setdefault("promiscuous", False)
    return {"interfaces": interfaces, "interface_count": len(interfaces)}


def interface_mtu_audit(interfaces: Any) -> dict[str, Any]:
    """Sinaliza MTUs fora do padrão (abaixo de 1280 ou jumbo).

    MTU abaixo de 1280 quebra o IPv6 (mínimo do protocolo); MTU
    acima de 1500 é jumbo e só faz sentido em rede local dedicada.
    Loopback é ignorado.
    """
    interfaces = _interfaces_from(interfaces)
    findings: list[dict[str, Any]] = []
    for iface in interfaces:
        name = str(iface.get("name") or "")
        if name == "lo":
            continue
        mtu = iface.get("mtu")
        if not isinstance(mtu, int):
            continue
        if mtu < 1280:
            findings.append({"interface": name, "mtu": mtu,
                             "severity": "alta",
                             "issue": "MTU abaixo do mínimo IPv6 (1280)"})
        elif mtu > 1500:
            findings.append({"interface": name, "mtu": mtu,
                             "severity": "baixa",
                             "issue": "MTU jumbo (> 1500)"})
    return {"findings": findings, "finding_count": len(findings),
            "interface_count": len(interfaces)}


def promiscuous_interface_detect(interfaces: Any) -> dict[str, Any]:
    """Detecta interfaces em modo promíscuo, típico de captura ativa.

    Aceita texto de `ip link` ou lista de interfaces (com
    ``promiscuous`` ou flag ``PROMISC``).
    """
    interfaces = _interfaces_from(interfaces)
    found: list[dict[str, Any]] = []
    for iface in interfaces:
        flags = iface.get("flags") or []
        if iface.get("promiscuous") or "PROMISC" in flags:
            found.append({"interface": iface.get("name"),
                          "mtu": iface.get("mtu"),
                          "state": iface.get("state")})
    return {"promiscuous": found, "promiscuous_count": len(found),
            "interface_count": len(interfaces)}


# ---------------------------------------------------------------------------
# ARP / MAC


def duplicate_ip_detect(neighbors: Any) -> dict[str, Any]:
    """Detecta o mesmo IP associado a MACs diferentes na tabela ARP.

    Agrupa vizinhos por IP; IP com mais de um MAC distinto é
    achado (possível ARP spoofing ou troca de placa).
    """
    neighbors = _neighbors_from(neighbors)
    by_ip: dict[str, set[str]] = {}
    for neighbor in neighbors:
        ip = neighbor.get("ip")
        mac = _normalize_mac(neighbor.get("mac"))
        if ip and mac:
            by_ip.setdefault(str(ip), set()).add(mac)
    duplicates = [{"ip": ip, "macs": sorted(macs)}
                  for ip, macs in by_ip.items() if len(macs) > 1]
    return {"duplicates": duplicates, "duplicate_count": len(duplicates)}


def mac_vendor_census(macs: Any, oui_db: Any = None) -> dict[str, Any]:
    """Classifica MACs inventariados por fabricante via base OUI local.

    Aceita lista de MACs (strings) ou de dicts com ``mac``. Usa a
    base embutida; ``oui_db`` permite ao operador passar um
    mapeamento próprio ``{"AA:BB:CC": "Fabricante"}``.
    """
    macs = _require_list(macs, "os MACs")
    database = dict(_OUI_DB)
    if oui_db is not None:
        if not isinstance(oui_db, dict):
            raise ValidationError("oui_db precisa ser um dicionário")
        for key, value in oui_db.items():
            oui = str(key).upper().replace("-", ":")
            parts = oui.split(":")
            if len(parts) >= 3:
                database[":".join(parts[:3])] = str(value)
    counts: dict[str, int] = {}
    classified: list[dict[str, Any]] = []
    for item in macs:
        raw = item.get("mac") if isinstance(item, dict) else item
        mac = _normalize_mac(raw)
        if mac is None:
            continue
        oui = ":".join(mac.split(":")[:3])
        vendor = database.get(oui, "desconhecido")
        counts[vendor] = counts.get(vendor, 0) + 1
        classified.append({"mac": mac, "oui": oui, "vendor": vendor})
    return {"classified": classified, "by_vendor": counts,
            "unknown_count": counts.get("desconhecido", 0),
            "mac_count": len(classified)}


def unknown_mac_report(neighbors: Any, known_macs: Any) -> dict[str, Any]:
    """Lista MACs da rede que não estão no inventário conhecido.

    ``neighbors`` aceita texto de `ip neigh` ou lista de MACs/
    vizinhos; ``known_macs`` é a lista do inventário do operador.
    """
    if isinstance(neighbors, str):
        entries = _neighbors_from(neighbors)
        macs = [_normalize_mac(n.get("mac")) for n in entries]
    else:
        entries = _require_list(neighbors, "os vizinhos")
        macs = []
        for item in entries:
            if isinstance(item, dict):
                macs.append(_normalize_mac(item.get("mac")))
            else:
                macs.append(_normalize_mac(item))
    known = _require_list(known_macs, "os MACs conhecidos")
    known_set = {_normalize_mac(m) for m in known}
    known_set.discard(None)
    unknown = sorted({m for m in macs if m and m not in known_set})
    return {"unknown_macs": unknown, "unknown_count": len(unknown)}


def mac_flapping_detect(snapshots: Any) -> dict[str, Any]:
    """Detecta MACs que aparecem em portas/IPs diferentes entre coletas.

    Cada snapshot é uma lista de dicts ``{"mac", "ip"|"interface"}``
    ou um dict ``{"label", "entries": [...]}``. MAC visto em mais
    de um local distinto é achado.
    """
    snapshots = _require_list(snapshots, "os snapshots")
    locations: dict[str, set[str]] = {}
    for snapshot in snapshots:
        entries = snapshot.get("entries") if isinstance(snapshot, dict) else snapshot
        if not isinstance(entries, (list, tuple)):
            raise ValidationError("cada snapshot precisa ter 'entries'")
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            mac = _normalize_mac(entry.get("mac"))
            if mac is None:
                continue
            location = str(entry.get("ip") or entry.get("interface") or "")
            if location:
                locations.setdefault(mac, set()).add(location)
    flapping = [{"mac": mac, "locations": sorted(locs)}
                for mac, locs in locations.items() if len(locs) > 1]
    return {"flapping": flapping, "flapping_count": len(flapping)}


def gratuitous_arp_detect(events: Any, allowed: Any = None) -> dict[str, Any]:
    """Detecta anúncios ARP gratuitous inesperados em captura ou tabela.

    Evento é um dict com ``sender_ip``, ``sender_mac`` e
    ``target_ip``. É gratuitous quando o IP do remetente é igual
    ao IP alvo. IPs em ``allowed`` são ignorados (ex.: VRRP/HA).
    """
    events = _require_list(events, "os eventos")
    allowed_set = set()
    if allowed is not None:
        allowed_set = {str(a) for a in _require_list(allowed, "os permitidos")}
    findings: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        sender_ip = str(event.get("sender_ip") or "")
        target_ip = str(event.get("target_ip") or "")
        if sender_ip and sender_ip == target_ip and sender_ip not in allowed_set:
            findings.append({**event, "issue": "ARP gratuitous inesperado"})
    return {"findings": findings, "finding_count": len(findings),
            "event_count": len(events)}


# ---------------------------------------------------------------------------
# Sub-redes, rotas e gateways


def subnet_inventory(routes: Any, neighbors: Any = None) -> dict[str, Any]:
    """Deriva sub-redes ativas a partir da tabela de rotas e vizinhos.

    Extrai os destinos CIDR das rotas e agrupa os IPs dos
    vizinhos em /24 para revelar sub-redes sem rota explícita.
    """
    routes = _routes_from(routes)
    subnets: dict[str, dict[str, Any]] = {}
    for route in routes:
        destination = str(route.get("destination") or "")
        if destination in ("default", ""):
            continue
        try:
            network = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            continue
        key = str(network)
        subnets.setdefault(key, {"network": key, "source": "route",
                                 "device": route.get("device"),
                                 "gateway": route.get("gateway")})
    if neighbors is not None:
        for neighbor in _neighbors_from(neighbors):
            ip = neighbor.get("ip")
            if not ip:
                continue
            try:
                address = ipaddress.ip_address(str(ip))
            except ValueError:
                continue
            if address.version != 4:
                continue
            network = ipaddress.ip_network(f"{address}/24", strict=False)
            key = str(network)
            subnets.setdefault(key, {"network": key, "source": "neighbors",
                                     "device": neighbor.get("device")})
    return {"subnets": sorted(subnets.values(), key=lambda s: s["network"]),
            "subnet_count": len(subnets)}


def subnet_overlap_detect(subnets: Any) -> dict[str, Any]:
    """Detecta sub-redes sobrepostas entre rotas e configurações.

    Aceita lista de CIDRs (strings) ou dicts com ``network``.
    Dois CIDRs se sobrepõem quando um contém o outro ou quando
    ``overlaps()`` é verdadeiro.
    """
    subnets = _require_list(subnets, "as sub-redes")
    networks: list[ipaddress._BaseNetwork] = []
    for item in subnets:
        text = item.get("network") if isinstance(item, dict) else item
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(str(text), strict=False))
        except ValueError as exc:
            raise ValidationError(f"sub-rede inválida: {text}") from exc
    overlaps: list[dict[str, Any]] = []
    for i, first in enumerate(networks):
        for second in networks[i + 1:]:
            if first.version != second.version:
                continue
            if first.overlaps(second):
                overlaps.append({"network_a": str(first),
                                 "network_b": str(second)})
    return {"overlaps": overlaps, "overlap_count": len(overlaps),
            "subnet_count": len(networks)}


def gateway_audit(routes: Any) -> dict[str, Any]:
    """Verifica gateway padrão, métrica e existência de gateways extras.

    Relata os gateways padrão encontrados e sinaliza ausência de
    gateway padrão ou múltiplos gateways padrão.
    """
    routes = _routes_from(routes)
    defaults = [r for r in routes if r.get("destination") == "default"]
    gateways = [r.get("gateway") for r in defaults if r.get("gateway")]
    findings: list[dict[str, Any]] = []
    if not defaults:
        findings.append({"severity": "alta",
                         "issue": "nenhum gateway padrão configurado"})
    elif len(defaults) > 1:
        findings.append({"severity": "média",
                         "issue": "múltiplos gateways padrão",
                         "gateways": gateways})
    return {"default_gateways": gateways, "default_count": len(defaults),
            "findings": findings}


def route_anomaly_detect(routes: Any, known_gateways: Any = None) -> dict[str, Any]:
    """Sinaliza rotas suspeitas (ex.: default via host desconhecido).

    Anormal é: default cujo gateway não está em nenhuma rede local
    conhecida nem na lista ``known_gateways``; default sem gateway;
    rota default duplicada com métricas iguais.
    """
    routes = _routes_from(routes)
    known = set()
    if known_gateways is not None:
        known = {str(g) for g in _require_list(known_gateways, "os gateways")}
    local_networks: list[ipaddress._BaseNetwork] = []
    for route in routes:
        destination = str(route.get("destination") or "")
        if destination in ("default", ""):
            continue
        try:
            local_networks.append(ipaddress.ip_network(destination, strict=False))
        except ValueError:
            continue
    findings: list[dict[str, Any]] = []
    defaults = [r for r in routes if r.get("destination") == "default"]
    for route in defaults:
        gateway = route.get("gateway")
        if not gateway:
            findings.append({"route": route, "severity": "média",
                             "issue": "rota default sem gateway"})
            continue
        if str(gateway) in known:
            continue
        try:
            gateway_ip = ipaddress.ip_address(str(gateway))
        except ValueError:
            findings.append({"route": route, "severity": "alta",
                             "issue": "gateway default com IP inválido"})
            continue
        if not any(gateway_ip in net for net in local_networks):
            findings.append({"route": route, "severity": "alta",
                             "issue": "gateway default fora das redes locais"})
    metrics = [r.get("metric") for r in defaults]
    if len(defaults) > 1 and len(set(metrics)) < len(metrics):
        findings.append({"severity": "média",
                         "issue": "gateways padrão com métrica duplicada"})
    return {"findings": findings, "finding_count": len(findings),
            "route_count": len(routes)}


def ipv6_neighbor_audit(neighbors: Any) -> dict[str, Any]:
    """Audita vizinhos IPv6 e endereços link-local da rede local.

    Aceita texto de `ip -6 neigh` ou lista de vizinhos. Relata
    vizinhos link-local (fe80::/10), roteadores anunciados e
    estados problemáticos (FAILED, INCOMPLETE).
    """
    neighbors = _neighbors_from(neighbors)
    v6 = []
    for neighbor in neighbors:
        ip = str(neighbor.get("ip") or "")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.version == 6:
            v6.append(neighbor)
    link_local = [n for n in v6
                  if ipaddress.ip_address(str(n["ip"])).is_link_local]
    routers = [n for n in v6 if n.get("router")]
    bad_states = [n for n in v6
                  if str(n.get("state") or "") in ("FAILED", "INCOMPLETE")]
    return {"ipv6_neighbors": v6, "ipv6_count": len(v6),
            "link_local": link_local, "link_local_count": len(link_local),
            "routers": routers, "router_count": len(routers),
            "bad_states": bad_states, "bad_state_count": len(bad_states)}


def rogue_ipv6_router_detect(ra_events: Any,
                             authorized_routers: Any = None) -> dict[str, Any]:
    """Detecta anúncios de roteador IPv6 (RA) de origem não autorizada.

    Cada evento é um dict ``{"router_ip", "prefix", ...}`` ou texto
    ``RA from <ip> prefix <cidr>``. Roteador fora de
    ``authorized_routers`` é achado de severidade alta.
    """
    events: list[dict[str, Any]] = []
    if isinstance(ra_events, str):
        for line in _require_text(ra_events, "os eventos RA").splitlines():
            match = re.search(
                r"RA\s+from\s+(\S+)(?:\s+prefix\s+(\S+))?", line,
                re.IGNORECASE)
            if match:
                events.append({"router_ip": match.group(1),
                               "prefix": match.group(2)})
    else:
        events = [e for e in _require_list(ra_events, "os eventos RA")
                  if isinstance(e, dict)]
    authorized = set()
    if authorized_routers is not None:
        authorized = {str(a) for a in
                      _require_list(authorized_routers, "os roteadores")}
    rogue: list[dict[str, Any]] = []
    for event in events:
        router_ip = str(event.get("router_ip") or event.get("source") or "")
        if router_ip and router_ip not in authorized:
            rogue.append({**event, "severity": "alta",
                          "issue": "roteador IPv6 não autorizado"})
    return {"rogue": rogue, "rogue_count": len(rogue),
            "event_count": len(events)}


# ---------------------------------------------------------------------------
# Anúncios locais (mDNS, SSDP, NetBIOS)


_MDNS_RE = re.compile(
    r"([A-Za-z0-9_.\-]+\.local|[A-Za-z0-9_.\-]+)\s+"
    r"(_[A-Za-z0-9\-]+\._(?:tcp|udp))",
    re.IGNORECASE)


def mdns_inventory(records: Any) -> dict[str, Any]:
    """Inventaria serviços anunciados via mDNS/Bonjour na rede local.

    Aceita texto (linhas estilo avahi-browse ou ``host;serviço``)
    ou lista de dicts ``{"service", "host", "port", "txt"}``.
    Agrupa por tipo de serviço.
    """
    services: list[dict[str, Any]] = []
    if isinstance(records, str):
        for line in _require_text(records, "os registros mDNS").splitlines():
            line = line.strip()
            if not line:
                continue
            match = _MDNS_RE.search(line)
            if match:
                services.append({"host": match.group(1),
                                 "service": match.group(2)})
                continue
            if ";" in line:
                parts = [p.strip() for p in line.split(";")]
                if len(parts) >= 2 and parts[1].startswith("_"):
                    services.append({"host": parts[0], "service": parts[1]})
    else:
        for item in _require_list(records, "os registros mDNS"):
            if not isinstance(item, dict):
                raise ValidationError("cada registro precisa ser um dicionário")
            if not item.get("service"):
                raise ValidationError("cada registro precisa de 'service'")
            services.append(item)
    by_service: dict[str, list[dict[str, Any]]] = {}
    for service in services:
        by_service.setdefault(str(service["service"]), []).append(service)
    return {"services": services, "service_count": len(services),
            "by_service": {k: len(v) for k, v in by_service.items()}}


def ssdp_device_inventory(messages: Any) -> dict[str, Any]:
    """Inventaria dispositivos anunciados via SSDP/UPnP na rede local.

    Aceita texto com blocos SSDP (NOTIFY ou resposta M-SEARCH)
    separados por linhas em branco, ou lista de dicts/strings.
    Extrai USN, ST/NT, LOCATION e SERVER de cada dispositivo.
    """
    blocks: list[str] = []
    if isinstance(messages, str):
        blocks = [b for b in re.split(r"\n\s*\n",
                                      _require_text(messages, "as mensagens SSDP"))
                  if b.strip()]
    else:
        for item in _require_list(messages, "as mensagens SSDP"):
            if isinstance(item, dict):
                blocks.append("\n".join(f"{k}: {v}" for k, v in item.items()))
            elif isinstance(item, str):
                blocks.append(item)
            else:
                raise ValidationError(
                    "cada mensagem precisa ser texto ou dicionário")
    devices: list[dict[str, Any]] = []
    for block in blocks:
        headers: dict[str, str] = {}
        first_line = ""
        for line in block.splitlines():
            line = line.strip()
            if not line:
                continue
            if ":" in line and not first_line:
                key, _, value = line.partition(":")
                headers[key.strip().upper()] = value.strip()
            elif ":" in line:
                key, _, value = line.partition(":")
                headers[key.strip().upper()] = value.strip()
            elif not first_line:
                first_line = line
        if not headers:
            continue
        usn = headers.get("USN")
        if not usn:
            continue
        devices.append({
            "usn": usn,
            "st": headers.get("ST") or headers.get("NT"),
            "location": headers.get("LOCATION"),
            "server": headers.get("SERVER"),
            "cache_control": headers.get("CACHE-CONTROL"),
            "first_line": first_line,
        })
    seen: dict[str, dict[str, Any]] = {}
    for device in devices:
        seen.setdefault(device["usn"], device)
    unique = list(seen.values())
    return {"devices": unique, "device_count": len(unique),
            "by_type": _count_by(unique, "st")}


def _count_by(items: list[dict[str, Any]], field: str) -> dict[str, int]:
    """Conta itens por valor de um campo."""
    counts: dict[str, int] = {}
    for item in items:
        key = str(item.get(field) or "desconhecido")
        counts[key] = counts.get(key, 0) + 1
    return counts


def netbios_name_inventory(records: Any) -> dict[str, Any]:
    """Inventaria nomes NetBIOS/LLMNR anunciados na rede local.

    Aceita texto estilo nmblookup (``IP NOME <00> UNIQUE``) ou
    lista de dicts ``{"name", "ip", "type", "suffix"}``. Agrupa
    nomes por IP.
    """
    names: list[dict[str, Any]] = []
    if isinstance(records, str):
        for line in _require_text(records, "os registros NetBIOS").splitlines():
            line = line.strip()
            if not line:
                continue
            match = re.match(
                r"(\S+)\s+(\S+)\s+<([0-9A-Fa-f]{2})>\s+(\S+)", line)
            if match:
                names.append({"ip": match.group(1), "name": match.group(2),
                              "suffix": match.group(3),
                              "type": match.group(4)})
    else:
        for item in _require_list(records, "os registros NetBIOS"):
            if not isinstance(item, dict):
                raise ValidationError("cada registro precisa ser um dicionário")
            if not item.get("name"):
                raise ValidationError("cada registro precisa de 'name'")
            names.append(item)
    by_ip: dict[str, list[str]] = {}
    for entry in names:
        ip = str(entry.get("ip") or "desconhecido")
        by_ip.setdefault(ip, []).append(str(entry["name"]))
    return {"names": names, "name_count": len(names),
            "by_ip": {ip: sorted(set(ns)) for ip, ns in by_ip.items()}}
