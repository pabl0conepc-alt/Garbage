"""Revisão de captura para exfiltração e exposição (grupo H, lote H03).

Analisa fluxos e pacotes da captura do operador: volume enviado para
fora, protocolos em claro, JA3/JA3S fora da baseline, exposição UPnP e
mDNS, e churn de conexões.

Tudo aqui é offline e só biblioteca padrão: fluxos/pacotes entram como
estruturas já fornecidas pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo de entrada. A entrada nunca é mutada.

Limitação LGPD: este módulo só analisa capturas da própria rede do
operador, já fornecidas por ele. Não correlaciona pessoas, não busca
dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from collections import Counter, defaultdict
from typing import Any, Iterable

from ..errors import ValidationError
from .network_packets_cand_h1 import _dns_name, _iter_records, _parse_dns

__all__ = [
    "exfiltration_volume_report",
    "cleartext_protocol_inventory",
    "ja3_anomaly_report",
    "upnp_exposure_detect",
    "mdns_exposure_report",
    "connection_churn_report",
]

_MAX_FLOWS = 100_000
_CLEARTEXT_PORTS = {
    21: "ftp", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 123: "ntp", 143: "imap", 161: "snmp", 389: "ldap",
    1883: "mqtt", 2049: "nfs", 5353: "mdns", 5355: "llmnr",
}
_DEFAULT_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                     "127.0.0.0/8", "fd00::/8", "fe80::/10")
_MDNS_SENSITIVE = {
    "_ssh._tcp", "_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp",
    "_printer._tcp", "_ipp._tcp", "_ipps._tcp", "_vnc._tcp",
    "_rdp._tcp", "_ftp._tcp", "_telnet._tcp",
}
_UPNP_WAN_TYPES = ("InternetGatewayDevice", "WANIPConnection",
                   "WANPPPConnection", "WANDevice")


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


def _as_bytes(value: Any) -> bytes:
    """Payload como bytes (bytes ou str)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    return b""


def _networks_of(networks: Any) -> list:
    """Lista de redes (CIDR) a partir de strings ou objetos ipaddress."""
    if networks is None:
        networks = _DEFAULT_INTERNAL
    if isinstance(networks, (str, bytes)):
        networks = [networks]
    parsed = []
    for item in networks:
        if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            parsed.append(item)
        else:
            try:
                parsed.append(ipaddress.ip_network(str(item), strict=False))
            except ValueError as exc:
                raise ValidationError(f"invalid network {item!r}: {exc}") from exc
    if not parsed:
        raise ValidationError("internal networks list is empty")
    return parsed


def _is_internal(address: str, networks: list) -> bool:
    """Se ``address`` pertence a alguma rede interna."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in networks)


def _flows_of(source: Any) -> list[dict[str, Any]]:
    """Fluxos normalizados a partir de fluxos ou de pacotes.

    Aceita lista de dicts de fluxo (com ``bytes_sent``/``bytes_recv``),
    lista de registros de pacote (com ``payload``) ou bytes pcap/pcapng.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        records = list(_iter_records(source))
        return _flows_from_packets(records)
    if isinstance(source, dict):
        flows = source.get("flows")
        if isinstance(flows, list):
            return _flows_of(flows)
        raise ValidationError("flows dict must contain a 'flows' list")
    if isinstance(source, (list, tuple)):
        items = list(source)
        if len(items) > _MAX_FLOWS:
            raise ValidationError(f"too many flows: max {_MAX_FLOWS}")
        if not items:
            return []
        if all(isinstance(item, dict) for item in items):
            if any("payload" in item for item in items):
                return _flows_from_packets(list(_iter_records(items)))
            return [_normalize_flow(item) for item in items]
        raise TypeError("flows must be a list of dicts")
    raise TypeError("source must be pcap bytes or a list of flow/packet dicts")


def _normalize_flow(flow: dict[str, Any]) -> dict[str, Any]:
    """Um fluxo em forma canônica (sem mutar a entrada)."""
    sent = _to_int(flow.get("bytes_sent"))
    recv = _to_int(flow.get("bytes_recv"))
    total = _to_int(flow.get("bytes"))
    if sent is None and total is not None:
        sent = total
    if recv is None:
        recv = 0
    packets = _to_int(flow.get("packets")) or 0
    start = _to_float(flow.get("start"))
    end = _to_float(flow.get("end"))
    duration = _to_float(flow.get("duration"))
    if duration is None and start is not None and end is not None:
        duration = max(end - start, 0.0)
    return {
        "src": str(flow.get("src", "") or ""),
        "dst": str(flow.get("dst", "") or ""),
        "sport": _to_int(flow.get("sport")),
        "dport": _to_int(flow.get("dport")),
        "proto": str(flow.get("proto", "") or "").lower(),
        "bytes_sent": sent or 0,
        "bytes_recv": recv or 0,
        "packets": packets,
        "duration": duration,
        "start": start,
        "end": end,
        "ja3": str(flow.get("ja3", "") or ""),
        "ja3s": str(flow.get("ja3s", "") or ""),
        "service": str(flow.get("service", "") or ""),
        "payload": _as_bytes(flow.get("payload", b"")),
    }


def _flows_from_packets(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrega registros de pacote em fluxos por 5-tupla sem direção."""
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        left = (record["src"], record["sport"])
        right = (record["dst"], record["dport"])
        first, second = sorted((left, right), key=lambda e: (str(e[0]), e[1] or 0))
        groups[(str(first[0]), str(second[0]), first[1], second[1],
                record["proto"])].append(record)
    flows: list[dict[str, Any]] = []
    for members in groups.values():
        members.sort(key=lambda r: r["ts"])
        first = members[0]
        sent = sum(len(r["payload"]) for r in members if r["src"] == first["src"])
        recv = sum(len(r["payload"]) for r in members if r["src"] != first["src"])
        flows.append({
            "src": first["src"], "dst": first["dst"],
            "sport": first["sport"], "dport": first["dport"],
            "proto": first["proto"], "bytes_sent": sent, "bytes_recv": recv,
            "packets": len(members),
            "duration": max(members[-1]["ts"] - members[0]["ts"], 0.0),
            "start": members[0]["ts"], "end": members[-1]["ts"],
            "ja3": "", "ja3s": "", "service": "",
            "payload": b"".join(r["payload"] for r in members)[:65536],
        })
    return flows


# ---------------------------------------------------------------------------
# Exfiltração e protocolos em claro
# ---------------------------------------------------------------------------

def exfiltration_volume_report(source: Any, internal_networks: Any = None) -> dict[str, Any]:
    """Ranqueia hosts por volume de bytes enviados para fora.

    Conta, por host interno, os bytes enviados a destinos fora das redes
    internas (padrão RFC 1918 + loopback + ULA). Só fluxos com origem
    interna e destino externo entram no ranking.
    """
    networks = _networks_of(internal_networks)
    flows = _flows_of(source)
    by_host: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"host": "", "bytes_out": 0, "bytes_in": 0, "flows": 0,
                 "destinations": set()})
    for flow in flows:
        src, dst = flow["src"], flow["dst"]
        if _is_internal(src, networks) and not _is_internal(dst, networks):
            entry = by_host[src]
            entry["host"] = src
            entry["bytes_out"] += flow["bytes_sent"]
            entry["bytes_in"] += flow["bytes_recv"]
            entry["flows"] += 1
            entry["destinations"].add(dst)
    ranking = [{
        "host": entry["host"], "bytes_out": entry["bytes_out"],
        "bytes_in": entry["bytes_in"], "flows": entry["flows"],
        "destinations": sorted(entry["destinations"]),
        "distinct_destinations": len(entry["destinations"]),
    } for entry in sorted(by_host.values(), key=lambda e: -e["bytes_out"])]
    return {
        "ranking": ranking,
        "totals": {"hosts": len(ranking),
                   "bytes_out": sum(r["bytes_out"] for r in ranking),
                   "flows": sum(r["flows"] for r in ranking)},
    }


def cleartext_protocol_inventory(source: Any) -> dict[str, Any]:
    """Inventaria protocolos sem criptografia em uso na captura.

    Classifica por porta conhecida (FTP, Telnet, HTTP, SMTP...) e, quando
    há payload, por assinatura (``GET``/``HTTP/``). Devolve fluxos e
    bytes por protocolo.
    """
    flows = _flows_of(source)
    inventory: dict[str, dict[str, Any]] = {}
    for flow in flows:
        protocol = ""
        for port in (flow["sport"], flow["dport"]):
            if port in _CLEARTEXT_PORTS:
                protocol = _CLEARTEXT_PORTS[port]
                break
        if not protocol and flow["payload"]:
            payload = flow["payload"]
            if payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ",
                                   b"HTTP/")):
                protocol = "http"
        if not protocol:
            continue
        entry = inventory.setdefault(protocol, {"protocol": protocol, "flows": 0,
                                                "bytes": 0, "hosts": set()})
        entry["flows"] += 1
        entry["bytes"] += flow["bytes_sent"] + flow["bytes_recv"]
        entry["hosts"].add(flow["src"])
        entry["hosts"].add(flow["dst"])
    result = [{
        "protocol": entry["protocol"], "flows": entry["flows"],
        "bytes": entry["bytes"], "hosts": sorted(entry["hosts"]),
    } for entry in sorted(inventory.values(), key=lambda e: -e["flows"])]
    return {"protocols": result,
            "totals": {"protocols": len(result),
                       "flows": sum(r["flows"] for r in result),
                       "bytes": sum(r["bytes"] for r in result)}}


def ja3_anomaly_report(source: Any, known_ja3: Any) -> dict[str, Any]:
    """Aponta JA3/JA3S fora do inventário conhecido do ambiente.

    ``known_ja3`` é lista/set/dict de hashes JA3 e JA3S conhecidos
    (dict pode separar ``{"ja3": [...], "ja3s": [...]}``). Fluxos com
    hash ausente da baseline são anomalias.
    """
    known_client: set[str] = set()
    known_server: set[str] = set()
    if isinstance(known_ja3, dict):
        for item in known_ja3.get("ja3", []) or []:
            known_client.add(str(item))
        for item in known_ja3.get("ja3s", []) or []:
            known_server.add(str(item))
        for item in known_ja3.get("both", []) or []:
            known_client.add(str(item))
            known_server.add(str(item))
    elif isinstance(known_ja3, (list, tuple, set)):
        for item in known_ja3:
            known_client.add(str(item))
            known_server.add(str(item))
    else:
        raise TypeError("known_ja3 must be a list, set or dict")
    flows = _flows_of(source)
    anomalies: list[dict[str, Any]] = []
    for flow in flows:
        reasons: list[str] = []
        if flow["ja3"] and flow["ja3"] not in known_client:
            reasons.append("UNKNOWN_JA3")
        if flow["ja3s"] and flow["ja3s"] not in known_server:
            reasons.append("UNKNOWN_JA3S")
        if reasons:
            anomalies.append({
                "src": flow["src"], "dst": flow["dst"],
                "sport": flow["sport"], "dport": flow["dport"],
                "proto": flow["proto"], "ja3": flow["ja3"], "ja3s": flow["ja3s"],
                "reasons": reasons,
            })
    return {"anomalies": anomalies,
            "totals": {"flows": len(flows), "anomalies": len(anomalies),
                       "unknown_ja3": sum(1 for a in anomalies if "UNKNOWN_JA3" in a["reasons"]),
                       "unknown_ja3s": sum(1 for a in anomalies if "UNKNOWN_JA3S" in a["reasons"])}}


# ---------------------------------------------------------------------------
# UPnP e mDNS
# ---------------------------------------------------------------------------

def _parse_ssdp(payload: bytes) -> dict[str, Any] | None:
    """Mensagem SSDP/UPnP: método/resposta + cabeçalhos."""
    try:
        text = payload.decode("utf-8", "replace")
    except UnicodeDecodeError:
        return None
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines:
        return None
    first = lines[0].strip()
    if first.startswith("NOTIFY"):
        kind = "notify"
    elif first.startswith("M-SEARCH"):
        kind = "m-search"
    elif first.startswith("HTTP/"):
        kind = "response"
    else:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().upper()] = value.strip()
    return {"kind": kind, "headers": headers}


def upnp_exposure_detect(packets: Any) -> dict[str, Any]:
    """Detecta anúncios/respostas UPnP expondo serviços na rede.

    Lê SSDP (UDP 1900): NOTIFY e respostas com LOCATION/USN/NT. Aponta
    como exposição WAN os tipos InternetGatewayDevice e WAN*Connection.
    """
    records = list(_iter_records(packets))
    findings: list[dict[str, Any]] = []
    for record in records:
        if record["proto"] != "udp" or (record["sport"] != 1900 and record["dport"] != 1900):
            continue
        parsed = _parse_ssdp(record["payload"])
        if parsed is None:
            continue
        headers = parsed["headers"]
        nt = headers.get("NT", "") or headers.get("ST", "")
        exposed_wan = any(wan in nt for wan in _UPNP_WAN_TYPES)
        findings.append({
            "src": record["src"], "dst": record["dst"],
            "kind": parsed["kind"],
            "location": _clean(headers.get("LOCATION", "")),
            "server": _clean(headers.get("SERVER", "")),
            "usn": _clean(headers.get("USN", "")),
            "nt": _clean(nt),
            "exposed_wan": exposed_wan,
            "ts": record["ts"],
        })
    return {"findings": findings,
            "totals": {"findings": len(findings),
                       "wan_exposed": sum(1 for f in findings if f["exposed_wan"]),
                       "locations": len({f["location"] for f in findings if f["location"]})}}


def _parse_dns_answers(payload: bytes) -> list[dict[str, Any]]:
    """Registros de resposta de uma mensagem DNS (PTR/SRV/TXT/A/AAAA)."""
    parsed = _parse_dns(payload)
    if parsed is None:
        return []
    pos = 12
    for _ in range(len(parsed["questions"])):
        name_pos = _dns_name(payload, pos)
        if name_pos is None:
            return []
        _name, pos = name_pos
        pos += 4
    answers: list[dict[str, Any]] = []
    total = parsed["answers"]
    for _ in range(total):
        name_pos = _dns_name(payload, pos)
        if name_pos is None:
            break
        name, pos = name_pos
        if pos + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", payload, pos)
        pos += 10
        if pos + rdlen > len(payload):
            break
        rdata = payload[pos:pos + rdlen]
        pos += rdlen
        value = ""
        if rtype == 12:  # PTR
            target = _dns_name(payload, pos - rdlen)
            value = target[0] if target else ""
        elif rtype == 33:  # SRV
            if rdlen >= 6:
                _prio, _weight, port = struct.unpack_from(">HHH", rdata, 0)
                target = _dns_name(payload, pos - rdlen + 6)
                value = f"{target[0]}:{port}" if target else f":{port}"
        elif rtype == 16:  # TXT
            parts: list[str] = []
            i = 0
            while i < len(rdata):
                length = rdata[i]
                parts.append(rdata[i + 1:i + 1 + length].decode("utf-8", "replace"))
                i += 1 + length
            value = ";".join(parts)
        elif rtype == 1 and rdlen == 4:
            value = ".".join(str(b) for b in rdata)
        elif rtype == 28 and rdlen == 16:
            value = ":".join(f"{struct.unpack_from('>H', rdata, 2 * i)[0]:x}" for i in range(8))
        answers.append({"name": name, "type": rtype, "value": _clean(value)})
    return answers


def mdns_exposure_report(packets: Any) -> dict[str, Any]:
    """Lista serviços anunciados via mDNS que não deveriam ser públicos.

    Lê respostas mDNS (UDP 5353) e sinaliza tipos sensíveis (SSH, SMB,
    impressora, VNC, RDP, FTP, Telnet, HTTP...). Instâncias anunciadas
    sem serem sensíveis entram em ``announced``.
    """
    records = list(_iter_records(packets))
    sensitive: list[dict[str, Any]] = []
    announced: list[dict[str, Any]] = []
    for record in records:
        if record["proto"] != "udp" or (record["sport"] != 5353 and record["dport"] != 5353):
            continue
        parsed = _parse_dns(record["payload"])
        if parsed is None or not parsed["is_response"]:
            continue
        for answer in _parse_dns_answers(record["payload"]):
            name = answer["name"]
            service = ""
            for part in name.split("."):
                if part.startswith("_"):
                    service = part
                    break
            if answer["type"] == 12:  # PTR: nome é o tipo de serviço
                service = name
            entry = {
                "src": record["src"], "service": _clean(name),
                "record_type": answer["type"], "value": answer["value"],
                "ts": record["ts"],
            }
            service_key = ".".join(p for p in name.split(".") if p.startswith("_"))[:64]
            if any(sensitive_type in service_key or sensitive_type in name
                   for sensitive_type in _MDNS_SENSITIVE):
                sensitive.append(entry)
            else:
                announced.append(entry)
    return {
        "sensitive": sensitive,
        "announced": announced,
        "totals": {"sensitive": len(sensitive), "announced": len(announced),
                   "services": len({e["service"] for e in sensitive + announced})},
    }


def connection_churn_report(source: Any, short_seconds: float = 5.0) -> dict[str, Any]:
    """Ranqueia hosts por conexões curtas e frequentes.

    Fluxos com duração < ``short_seconds`` contam como curtos. O ranking
    é por número de fluxos curtos por origem.
    """
    if not isinstance(short_seconds, (int, float)) or short_seconds <= 0:
        raise ValidationError("short_seconds must be positive")
    flows = _flows_of(source)
    by_src: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"host": "", "short_flows": 0, "total_flows": 0,
                 "short_bytes": 0, "durations": []})
    for flow in flows:
        entry = by_src[flow["src"]]
        entry["host"] = flow["src"]
        entry["total_flows"] += 1
        duration = flow["duration"]
        if duration is not None and duration < short_seconds:
            entry["short_flows"] += 1
            entry["short_bytes"] += flow["bytes_sent"] + flow["bytes_recv"]
            entry["durations"].append(duration)
    ranking = []
    for entry in by_src.values():
        if entry["short_flows"] == 0:
            continue
        durations = entry["durations"]
        ranking.append({
            "host": entry["host"],
            "short_flows": entry["short_flows"],
            "total_flows": entry["total_flows"],
            "short_pct": round(100.0 * entry["short_flows"] / entry["total_flows"], 2),
            "short_bytes": entry["short_bytes"],
            "avg_short_duration": round(sum(durations) / len(durations), 3),
        })
    ranking.sort(key=lambda r: (-r["short_flows"], r["host"]))
    return {
        "ranking": ranking,
        "totals": {"hosts": len(ranking),
                   "short_flows": sum(r["short_flows"] for r in ranking),
                   "total_flows": len(flows)},
    }
