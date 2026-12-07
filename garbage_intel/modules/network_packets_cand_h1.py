"""Indicadores de rede a partir de captura própria (grupo H, lote H03).

Analisa pacotes da captura do operador (bytes pcap/pcapng ou registros
normalizados em memória): túneis DNS/ICMP, credenciais em claro, NTP,
SMB lateral, Kerberos, NetBIOS/LLMNR, FTP, Telnet, SMTP, fragmentos IP
e MQTT.

Tudo aqui é offline e só biblioteca padrão: a captura entra como bytes
ou registros já fornecidos pelo operador; nenhuma função faz requisição
de rede nem executa conteúdo de entrada. A entrada nunca é mutada.

Segredos: valores de credenciais nunca aparecem na saída — no máximo o
tipo de evidência e o tamanho do token.

Limitação LGPD: este módulo só analisa capturas da própria rede do
operador, já fornecidas por ele. Não correlaciona pessoas, não busca
dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import struct
from collections import Counter, defaultdict
from typing import Any, Iterable, Iterator

from ..errors import ValidationError
from ..network_packets import iter_ip_packets

__all__ = [
    "dns_tunnel_indicator",
    "dns_query_entropy_report",
    "cleartext_credential_detect",
    "icmp_tunnel_indicator",
    "ntp_amplification_indicator",
    "smb_lateral_indicator",
    "kerberos_anomaly_report",
    "netbios_exposure_detect",
    "ftp_session_inventory",
    "telnet_session_detect",
    "smtp_cleartext_detect",
    "fragment_overlap_detect",
    "mqtt_inventory",
]

_MAX_PACKETS = 200_000
_MAX_PAYLOAD = 1_048_576
_DNS_ENTROPY_THRESHOLD = 4.0
_DNS_LONG_NAME = 50
_ICMP_LARGE_PAYLOAD = 128
_KRB_PREAUTH_FAILED = 24
_KNOWN_PORTS = {21: "ftp", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
                110: "pop3", 123: "ntp", 143: "imap", 389: "ldap", 445: "smb",
                1883: "mqtt", 5353: "mdns", 5355: "llmnr"}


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


def _entropy(text: str) -> float:
    """Entropia de Shannon (bits/caractere) de ``text``."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _ip_to_record(ts: float, packet: bytes) -> dict[str, Any] | None:
    """Pacote IP bruto em registro normalizado (IPv4/IPv6, TCP/UDP/ICMP)."""
    if not packet:
        return None
    version = packet[0] >> 4
    record: dict[str, Any] = {
        "ts": ts, "src": "", "dst": "", "proto": "", "sport": None, "dport": None,
        "payload": b"", "flags": "", "icmp_type": None, "icmp_code": None,
        "frag_id": None, "frag_offset": None, "frag_more": False,
        "ip_len": len(packet), "ip_version": version,
    }
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        if len(packet) < ihl:
            return None
        total = struct.unpack_from(">H", packet, 2)[0]
        ident = struct.unpack_from(">H", packet, 4)[0]
        frag_field = struct.unpack_from(">H", packet, 6)[0]
        proto_num = packet[9]
        src = ".".join(str(b) for b in packet[12:16])
        dst = ".".join(str(b) for b in packet[16:20])
        body = packet[ihl:total] if 0 < total <= len(packet) else packet[ihl:]
        record.update({
            "src": src, "dst": dst, "frag_id": ident,
            "frag_offset": (frag_field & 0x1FFF) * 8,
            "frag_more": bool(frag_field & 0x2000),
        })
    elif version == 6:
        if len(packet) < 40:
            return None
        proto_num = packet[6]
        src = ":".join(f"{struct.unpack_from('>H', packet, 8 + 2 * i)[0]:x}" for i in range(8))
        dst = ":".join(f"{struct.unpack_from('>H', packet, 24 + 2 * i)[0]:x}" for i in range(8))
        body = packet[40:]
        record.update({"src": src, "dst": dst})
    else:
        return None
    names = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
    record["proto"] = names.get(proto_num, str(proto_num))
    if proto_num == 6 and len(body) >= 20:  # TCP
        sport, dport = struct.unpack_from(">HH", body, 0)
        offset = (body[12] >> 4) * 4
        flags_byte = body[13]
        flags = "".join(name for bit, name in
                        ((0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"),
                         (0x10, "A"), (0x20, "U")) if flags_byte & bit)
        record.update({"sport": sport, "dport": dport, "flags": flags,
                       "payload": body[offset:] if offset <= len(body) else b""})
    elif proto_num == 17 and len(body) >= 8:  # UDP
        sport, dport = struct.unpack_from(">HH", body, 0)
        record.update({"sport": sport, "dport": dport, "payload": body[8:]})
    elif proto_num in (1, 58) and len(body) >= 4:  # ICMP
        record.update({"icmp_type": body[0], "icmp_code": body[1],
                       "payload": body[8:] if len(body) > 8 else body[4:]})
    else:
        record["payload"] = body
    return record


def _iter_records(packets: Any) -> Iterator[dict[str, Any]]:
    """Normaliza a entrada em registros de pacote.

    Aceita bytes pcap/pcapng, lista de dicts ou lista de tuplas
    ``(ts, src, dst, proto, sport, dport, payload)``.
    """
    if isinstance(packets, (bytes, bytearray, memoryview)):
        data = bytes(packets)
        if len(data) > 64 * 1024 * 1024:
            raise ValidationError("capture too large: max 64 MiB")
        count = 0
        for ts, _linktype, ip_packet in iter_ip_packets(data):
            record = _ip_to_record(ts, ip_packet)
            if record is None:
                continue
            count += 1
            if count > _MAX_PACKETS:
                raise ValidationError(f"too many packets: max {_MAX_PACKETS}")
            yield record
        return
    if isinstance(packets, (list, tuple)):
        count = 0
        for item in packets:
            count += 1
            if count > _MAX_PACKETS:
                raise ValidationError(f"too many packets: max {_MAX_PACKETS}")
            if isinstance(item, dict):
                payload = _as_bytes(item.get("payload", b""))[:_MAX_PAYLOAD]
                yield {
                    "ts": _to_float(item.get("ts")) or 0.0,
                    "src": str(item.get("src", "") or ""),
                    "dst": str(item.get("dst", "") or ""),
                    "proto": str(item.get("proto", "") or "").lower(),
                    "sport": _to_int(item.get("sport")),
                    "dport": _to_int(item.get("dport")),
                    "payload": payload,
                    "flags": str(item.get("flags", "") or ""),
                    "icmp_type": _to_int(item.get("icmp_type")),
                    "icmp_code": _to_int(item.get("icmp_code")),
                    "frag_id": _to_int(item.get("frag_id")),
                    "frag_offset": _to_int(item.get("frag_offset")),
                    "frag_more": bool(item.get("frag_more", False)),
                    "ip_len": _to_int(item.get("ip_len")),
                    "ip_version": _to_int(item.get("ip_version")) or 4,
                }
            elif isinstance(item, (list, tuple)) and len(item) == 7:
                ts, src, dst, proto, sport, dport, payload = item
                yield {
                    "ts": _to_float(ts) or 0.0, "src": str(src or ""), "dst": str(dst or ""),
                    "proto": str(proto or "").lower(), "sport": _to_int(sport),
                    "dport": _to_int(dport), "payload": _as_bytes(payload)[:_MAX_PAYLOAD],
                    "flags": "", "icmp_type": None, "icmp_code": None,
                    "frag_id": None, "frag_offset": None, "frag_more": False,
                    "ip_len": None, "ip_version": 4,
                }
            else:
                raise TypeError("packets must be dicts or 7-tuples")
        return
    raise TypeError("packets must be pcap bytes or a list of packet records")


def _records(packets: Any) -> list[dict[str, Any]]:
    """Lista materializada de registros de pacote."""
    return list(_iter_records(packets))


def _flow_key(record: dict[str, Any]) -> tuple[str, str, int | None, int | None, str]:
    """Chave de fluxo sem direção (par ordenado de endpoints)."""
    left = (record["src"], record["sport"])
    right = (record["dst"], record["dport"])
    first, second = sorted((left, right), key=lambda e: (str(e[0]), e[1] or 0))
    return (str(first[0]), str(second[0]), first[1], second[1], record["proto"])


def _group_flows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupa registros em fluxos bidirecionais ordenados por tempo."""
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[_flow_key(record)].append(record)
    flows: list[dict[str, Any]] = []
    for key, members in groups.items():
        members.sort(key=lambda r: r["ts"])
        first = members[0]
        flows.append({
            "src": first["src"], "dst": first["dst"],
            "sport": first["sport"], "dport": first["dport"],
            "proto": first["proto"], "packets": members,
            "start": members[0]["ts"], "end": members[-1]["ts"],
            "bytes": sum(len(r["payload"]) for r in members),
        })
    return flows


def _dns_name(message: bytes, offset: int) -> tuple[str, int] | None:
    """Nome DNS a partir de ``offset`` (com ponteiros de compressão)."""
    labels: list[str] = []
    pos = offset
    jumped = False
    end = offset
    hops = 0
    while pos < len(message):
        length = message[pos]
        if length == 0:
            if not jumped:
                end = pos + 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(message):
                return None
            pointer = ((length & 0x3F) << 8) | message[pos + 1]
            if not jumped:
                end = pos + 2
            jumped = True
            pos = pointer
            hops += 1
            if hops > 10:
                return None
            continue
        if length & 0xC0:
            return None
        pos += 1
        if pos + length > len(message):
            return None
        try:
            labels.append(message[pos:pos + length].decode("utf-8", "replace"))
        except UnicodeDecodeError:
            return None
        pos += length
    else:
        return None
    return (".".join(labels), end)


def _parse_dns(payload: bytes) -> dict[str, Any] | None:
    """Cabeçalho + perguntas de uma mensagem DNS (ou None se inválida)."""
    if len(payload) < 12:
        return None
    ident, flags, qdcount, ancount = struct.unpack_from(">HHHH", payload, 0)
    if qdcount > 64:
        return None
    pos = 12
    questions: list[dict[str, Any]] = []
    for _ in range(qdcount):
        parsed = _dns_name(payload, pos)
        if parsed is None:
            return None
        name, pos = parsed
        if pos + 4 > len(payload):
            return None
        qtype, _qclass = struct.unpack_from(">HH", payload, pos)
        pos += 4
        questions.append({"name": name, "qtype": qtype})
    return {
        "id": ident, "is_response": bool(flags & 0x8000),
        "rcode": flags & 0x000F, "questions": questions,
        "answers": ancount,
    }

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def _dns_queries(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Consultas DNS (porta 53, UDP/TCP) com nome, entropia e tamanho."""
    queries: list[dict[str, Any]] = []
    for record in records:
        if record["proto"] != "udp" and record["proto"] != "tcp":
            continue
        if record["sport"] != 53 and record["dport"] != 53:
            continue
        parsed = _parse_dns(record["payload"])
        if parsed is None or parsed["is_response"]:
            continue
        for question in parsed["questions"]:
            name = question["name"]
            labels = name.split(".") if name else []
            queries.append({
                "ts": record["ts"], "src": record["src"], "dst": record["dst"],
                "name": name, "qtype": question["qtype"],
                "length": len(name),
                "labels": len(labels),
                "max_label": max((len(l) for l in labels), default=0),
                "entropy": round(_entropy(name), 2),
            })
    return queries


def dns_tunnel_indicator(packets: Any, entropy_threshold: float = _DNS_ENTROPY_THRESHOLD,
                         min_length: int = _DNS_LONG_NAME) -> dict[str, Any]:
    """Sinaliza consultas DNS com entropia/tamanho típicos de túnel.

    Sinaliza nomes com entropia >= ``entropy_threshold`` e comprimento >=
    32, ou comprimento >= ``min_length``, ou muitas etiquetas longas.
    Devolve as consultas sinalizadas e o resumo por origem.
    """
    if not isinstance(entropy_threshold, (int, float)) or entropy_threshold <= 0:
        raise ValidationError("entropy_threshold must be positive")
    if not isinstance(min_length, int) or min_length < 1:
        raise ValidationError("min_length must be a positive int")
    queries = _dns_queries(_records(packets))
    flagged: list[dict[str, Any]] = []
    for query in queries:
        reasons: list[str] = []
        if query["entropy"] >= entropy_threshold and query["length"] >= 32:
            reasons.append("HIGH_ENTROPY")
        if query["length"] >= min_length:
            reasons.append("LONG_NAME")
        if query["labels"] >= 6 and query["max_label"] >= 20:
            reasons.append("MANY_LONG_LABELS")
        if reasons:
            flagged.append({**query, "reasons": reasons})
    by_src: dict[str, int] = Counter(f["src"] for f in flagged)
    return {
        "flagged": flagged,
        "by_source": [{"src": src, "flagged": count} for src, count in by_src.most_common()],
        "totals": {"queries": len(queries), "flagged": len(flagged)},
    }


def dns_query_entropy_report(packets: Any) -> dict[str, Any]:
    """Calcula entropia dos nomes consultados por host."""
    queries = _dns_queries(_records(packets))
    by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for query in queries:
        by_src[query["src"]].append(query)
    hosts: list[dict[str, Any]] = []
    for src in sorted(by_src):
        group = by_src[src]
        entropies = [q["entropy"] for q in group]
        longest = max(group, key=lambda q: q["length"])
        hosts.append({
            "src": src,
            "queries": len(group),
            "avg_entropy": round(sum(entropies) / len(entropies), 2),
            "max_entropy": max(entropies),
            "longest_name": longest["name"],
            "longest_length": longest["length"],
            "unique_names": len({q["name"] for q in group}),
        })
    return {"hosts": sorted(hosts, key=lambda h: -h["max_entropy"]),
            "totals": {"hosts": len(hosts), "queries": len(queries)}}


# ---------------------------------------------------------------------------
# Credenciais em claro e túneis
# ---------------------------------------------------------------------------

def cleartext_credential_detect(packets: Any) -> dict[str, Any]:
    """Detecta credenciais em claro (HTTP Basic, FTP, Telnet) na captura própria.

    A saída nunca inclui o valor da credencial: só o protocolo, o fluxo,
    o tipo de evidência e o tamanho do token.
    """
    records = _records(packets)
    findings: list[dict[str, Any]] = []
    for record in records:
        if record["proto"] != "tcp":
            continue
        payload = record["payload"]
        if not payload:
            continue
        text = payload.decode("utf-8", "replace")
        flow = {"src": record["src"], "dst": record["dst"],
                "sport": record["sport"], "dport": record["dport"]}
        basic = re.search(r"Authorization:\s*Basic\s+(\S+)", text, re.IGNORECASE)
        if basic:
            findings.append({**flow, "protocol": "http", "evidence": "HTTP_BASIC_AUTH",
                             "token_length": len(basic.group(1))})
        for command in ("USER", "PASS"):
            if re.search(rf"(?m)^{command}\s+\S+", text):
                findings.append({**flow, "protocol": "ftp", "evidence": f"FTP_{command}",
                                 "token_length": 0})
        if re.search(r"(?im)^(login|username):\s*$", text) or "Password:" in text:
            findings.append({**flow, "protocol": "telnet", "evidence": "TELNET_LOGIN_PROMPT",
                             "token_length": 0})
        if re.search(r"(?im)^AUTH\s+(PLAIN|LOGIN)\s*(\S+)?", text):
            findings.append({**flow, "protocol": "smtp", "evidence": "SMTP_AUTH_PLAIN",
                             "token_length": 0})
    return {"findings": findings, "totals": {"findings": len(findings),
                                             "flows": len({(f['src'], f['dst'], f['sport'], f['dport'])
                                                           for f in findings})}}


def icmp_tunnel_indicator(packets: Any, min_payload: int = _ICMP_LARGE_PAYLOAD,
                          min_count: int = 10) -> dict[str, Any]:
    """Sinaliza payloads ICMP grandes ou regulares típicos de túnel.

    Por origem: conta echo request/reply, tamanho médio/máximo do payload
    e regularidade (desvio padrão baixo). Sinaliza payload médio >=
    ``min_payload`` ou muitas mensagens de tamanho quase idêntico.
    """
    if not isinstance(min_payload, int) or min_payload < 1:
        raise ValidationError("min_payload must be a positive int")
    if not isinstance(min_count, int) or min_count < 1:
        raise ValidationError("min_count must be a positive int")
    records = [r for r in _records(packets)
               if r["proto"] in ("icmp", "icmpv6") and r["icmp_type"] in (0, 8, 128, 129)]
    by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_src[record["src"]].append(record)
    entries: list[dict[str, Any]] = []
    for src in sorted(by_src):
        group = by_src[src]
        sizes = [len(r["payload"]) for r in group]
        avg = sum(sizes) / len(sizes)
        variance = sum((s - avg) ** 2 for s in sizes) / len(sizes)
        stddev = math.sqrt(variance)
        reasons: list[str] = []
        if avg >= min_payload:
            reasons.append("LARGE_PAYLOAD")
        if len(group) >= min_count and stddev <= 4:
            reasons.append("REGULAR_SIZE")
        entries.append({
            "src": src, "count": len(group),
            "avg_payload": round(avg, 1), "max_payload": max(sizes),
            "stddev": round(stddev, 1),
            "flagged": bool(reasons), "reasons": reasons,
        })
    return {"sources": entries,
            "totals": {"icmp_messages": len(records),
                       "flagged_sources": sum(1 for e in entries if e["flagged"])}}


def ntp_amplification_indicator(packets: Any, min_factor: float = 10.0) -> dict[str, Any]:
    """Sinaliza respostas NTP monlist/amplificadas na captura.

    Detecta requisições monlist (modo 7, código 42) e respostas do mesmo
    servidor com fator de amplificação >= ``min_factor``.
    """
    if not isinstance(min_factor, (int, float)) or min_factor <= 0:
        raise ValidationError("min_factor must be positive")
    records = [r for r in _records(packets)
               if r["proto"] == "udp" and (r["sport"] == 123 or r["dport"] == 123)]
    requests: list[dict[str, Any]] = []
    responses: list[dict[str, Any]] = []
    for record in records:
        payload = record["payload"]
        if len(payload) < 4:
            continue
        mode = payload[0] & 0x07
        if mode != 7:
            continue
        is_monlist = payload[3] == 42
        if record["dport"] == 123 and is_monlist:
            requests.append({**record, "request_len": len(payload)})
        elif record["sport"] == 123:
            responses.append({**record, "response_len": len(payload)})
    findings: list[dict[str, Any]] = []
    for response in responses:
        server = response["src"]
        matching = [req for req in requests if req["dst"] == server]
        req_len = matching[0]["request_len"] if matching else 8
        factor = response["response_len"] / req_len if req_len else 0.0
        findings.append({
            "server": server, "client": response["dst"],
            "request_len": req_len, "response_len": response["response_len"],
            "amplification_factor": round(factor, 1),
            "flagged": factor >= min_factor,
        })
    return {
        "monlist_requests": len(requests),
        "responses": findings,
        "totals": {"monlist_requests": len(requests), "responses": len(findings),
                   "flagged": sum(1 for f in findings if f["flagged"])},
    }


def smb_lateral_indicator(packets: Any) -> dict[str, Any]:
    """Sinaliza acessos a shares administrativos (C$, ADMIN$) na captura.

    Procura os nomes dos shares em ASCII e UTF-16LE dentro de payloads
    TCP 445 (SMB tree connect).
    """
    records = _records(packets)
    ascii_patterns = {
        "C$": re.compile(rb"\\\\C\$"),
        "ADMIN$": re.compile(rb"\\\\ADMIN\$"),
        "IPC$": re.compile(rb"\\\\IPC\$"),
    }
    # UTF-16LE do prefixo "\\" + nome do share (SMB2 tree connect).
    utf16_patterns = {share: ("\\\\" + share).encode("utf-16-le")
                      for share in ("C$", "ADMIN$", "IPC$")}
    findings: list[dict[str, Any]] = []
    for record in records:
        if record["proto"] != "tcp" or record["dport"] != 445:
            continue
        payload = record["payload"]
        for share in ("C$", "ADMIN$", "IPC$"):
            if ascii_patterns[share].search(payload) or utf16_patterns[share] in payload:
                findings.append({
                    "src": record["src"], "dst": record["dst"],
                    "sport": record["sport"], "dport": record["dport"],
                    "share": share, "ts": record["ts"],
                })
                break
    return {"findings": findings,
            "totals": {"findings": len(findings),
                       "shares": Counter(f["share"] for f in findings),
                       "sources": len({f["src"] for f in findings})}}


# ---------------------------------------------------------------------------
# Kerberos, NetBIOS, FTP, Telnet, SMTP
# ---------------------------------------------------------------------------

def _der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Um TLV DER a partir de ``offset``: (tag, valor, próximo offset)."""
    if offset >= len(data):
        return None
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        return None
    length = data[pos]
    pos += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
            return None
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        return None
    return tag, data[pos:pos + length], pos + length


def _der_children(data: bytes) -> list[tuple[int, bytes]]:
    """Filhos TLV de um valor construído."""
    children: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        parsed = _der_tlv(data, pos)
        if parsed is None:
            break
        tag, value, pos = parsed
        children.append((tag, value))
    return children


def _kerberos_message(payload: bytes) -> dict[str, Any] | None:
    """Mensagem Kerberos (tag de aplicação DER) com erro/principal, se houver."""
    data = payload
    if len(data) >= 4:
        declared = struct.unpack_from(">I", data, 0)[0]
        if declared == len(data) - 4:
            data = data[4:]
    if not data or data[0] not in (0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x7E):
        return None
    app_tag = data[0]
    kinds = {0x6A: "AS-REQ", 0x6B: "AS-REP", 0x6C: "TGS-REQ", 0x6D: "TGS-REP",
             0x6E: "AP-REQ", 0x7E: "KRB-ERROR"}
    parsed = _der_tlv(data, 0)
    if parsed is None:
        return {"kind": kinds[app_tag], "error_code": None, "principal": ""}
    _tag, value, _next = parsed
    result: dict[str, Any] = {"kind": kinds[app_tag], "error_code": None, "principal": ""}
    if app_tag != 0x7E:
        return result
    for tag, field in _der_children(value):
        if tag == 0xA6:  # error-code [6] INTEGER
            inner = _der_children(field)
            if inner and inner[0][0] == 0x02:
                result["error_code"] = int.from_bytes(inner[0][1], "big", signed=True)
        elif tag == 0xA8:  # cname [8]: PrincipalName (SEQUENCE) -> [1] -> strings
            names: list[str] = []
            seq_children = _der_children(field)
            principal = seq_children[0][1] if seq_children and seq_children[0][0] == 0x30 else field
            for child_tag, child in _der_children(principal):
                if child_tag == 0xA1:  # name-string [1]
                    inner = _der_children(child)
                    seq_body = inner[0][1] if inner and inner[0][0] == 0x30 else child
                    for str_tag, str_val in _der_children(seq_body):
                        if str_tag == 0x1B:  # GeneralString
                            names.append(str_val.decode("utf-8", "replace"))
            result["principal"] = "/".join(names)
    return result


def kerberos_anomaly_report(packets: Any) -> dict[str, Any]:
    """Resume falhas de pré-autenticação Kerberos por conta.

    Conta mensagens Kerberos (porta 88) por tipo e, para KRB-ERROR,
    extrai o código de erro e o principal. O código 24 é pré-autenticação
    falhada; muitas falhas para a mesma conta são anomalia.
    """
    records = [r for r in _records(packets)
               if (r["sport"] == 88 or r["dport"] == 88) and r["proto"] in ("tcp", "udp")]
    messages: list[dict[str, Any]] = []
    for record in records:
        parsed = _kerberos_message(record["payload"])
        if parsed is None:
            continue
        messages.append({**parsed, "src": record["src"], "dst": record["dst"],
                         "ts": record["ts"]})
    by_account: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"account": "", "preauth_failures": 0, "errors": Counter()})
    error_counts: Counter = Counter()
    for message in messages:
        if message["kind"] != "KRB-ERROR":
            continue
        code = message["error_code"]
        if code is not None:
            error_counts[code] += 1
        account = message["principal"] or "unknown"
        entry = by_account[account]
        entry["account"] = account
        if code is not None:
            entry["errors"][code] += 1
        if code == _KRB_PREAUTH_FAILED:
            entry["preauth_failures"] += 1
    accounts = [{
        "account": entry["account"],
        "preauth_failures": entry["preauth_failures"],
        "errors": dict(entry["errors"]),
    } for entry in sorted(by_account.values(), key=lambda e: -e["preauth_failures"])]
    return {
        "accounts": accounts,
        "message_kinds": dict(Counter(m["kind"] for m in messages)),
        "error_codes": dict(error_counts),
        "totals": {"kerberos_messages": len(messages),
                   "errors": sum(1 for m in messages if m["kind"] == "KRB-ERROR"),
                   "preauth_failures": sum(a["preauth_failures"] for a in accounts)},
    }


def _decode_netbios_name(encoded: str) -> str:
    """Nome NetBIOS codificado (pares A-P) em texto legível."""
    if len(encoded) != 32:
        return ""
    out = bytearray()
    for i in range(0, 32, 2):
        high = ord(encoded[i]) - ord("A")
        low = ord(encoded[i + 1]) - ord("A")
        if not 0 <= high <= 15 or not 0 <= low <= 15:
            return ""
        out.append((high << 4) | low)
    return out.decode("ascii", "replace").rstrip(" \x00")


def netbios_exposure_detect(packets: Any) -> dict[str, Any]:
    """Detecta respostas NBNS/LLMNR expondo nomes de hosts.

    NBNS (UDP 137): decodifica o nome NetBIOS da pergunta/resposta.
    LLMNR (UDP 5355): lê o nome DNS da pergunta. Respostas (bit QR)
    expõem o nome do host que responde.
    """
    records = [r for r in _records(packets)
               if r["proto"] == "udp" and (r["sport"] in (137, 5355) or r["dport"] in (137, 5355))]
    findings: list[dict[str, Any]] = []
    for record in records:
        payload = record["payload"]
        port = record["sport"] if record["sport"] in (137, 5355) else record["dport"]
        if len(payload) < 12:
            continue
        _ident, flags = struct.unpack_from(">HH", payload, 0)
        is_response = bool(flags & 0x8000)
        name = ""
        if port == 137:
            parsed = _dns_name(payload, 12)
            if parsed is not None:
                name = _decode_netbios_name(parsed[0].split(".")[0])
        else:
            parsed = _dns_name(payload, 12)
            if parsed is not None:
                name = parsed[0]
        if not name:
            continue
        findings.append({
            "src": record["src"], "dst": record["dst"], "port": port,
            "protocol": "NBNS" if port == 137 else "LLMNR",
            "name": _clean(name), "is_response": is_response, "ts": record["ts"],
        })
    return {"findings": findings,
            "totals": {"findings": len(findings),
                       "responses": sum(1 for f in findings if f["is_response"]),
                       "names": len({f["name"] for f in findings})}}

def _mask_user(value: str) -> str:
    """Usuário mascarado: primeiro caractere + asteriscos (sem vazar o nome)."""
    if not value:
        return ""
    return value[0] + "*" * max(len(value) - 1, 0)


def ftp_session_inventory(packets: Any) -> dict[str, Any]:
    """Inventaria sessões FTP e modo (ativo/passivo) na captura.

    Lê comandos do canal de controle (porta 21): USER, PASV/PORT e
    transferências. O nome de usuário sai mascarado.
    """
    records = [r for r in _records(packets)
               if r["proto"] == "tcp" and (r["sport"] == 21 or r["dport"] == 21)]
    sessions: list[dict[str, Any]] = []
    for flow in _group_flows(records):
        client_text = b"\n".join(
            r["payload"] for r in flow["packets"] if r["dport"] == 21)
        server_text = b"\n".join(
            r["payload"] for r in flow["packets"] if r["sport"] == 21)
        text = (client_text + b"\n" + server_text).decode("utf-8", "replace")
        user = ""
        mode = ""
        data_port = None
        commands: list[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            upper = line.upper()
            command = upper.split(" ", 1)[0]
            if command in ("USER", "PASS", "PASV", "PORT", "RETR", "STOR",
                           "LIST", "QUIT", "TYPE", "CWD"):
                commands.append(command)
            if upper.startswith("USER "):
                user = line[5:].strip()
            elif upper.startswith("PASV"):
                mode = "passive"
            elif upper.startswith("PORT "):
                mode = "active"
                parts = line[5:].strip().split(",")
                if len(parts) == 6:
                    try:
                        data_port = int(parts[4]) * 256 + int(parts[5])
                    except ValueError:
                        data_port = None
            elif upper.startswith("227"):
                match = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", line)
                if match:
                    mode = "passive"
                    data_port = int(match.group(5)) * 256 + int(match.group(6))
        if not commands and not user:
            continue
        sessions.append({
            "src": flow["src"], "dst": flow["dst"],
            "sport": flow["sport"], "dport": flow["dport"],
            "user_masked": _mask_user(user),
            "mode": mode or "unknown",
            "data_port": data_port,
            "commands": sorted(set(commands)),
            "start": flow["start"], "end": flow["end"],
            "bytes": flow["bytes"],
        })
    return {"sessions": sessions,
            "totals": {"sessions": len(sessions),
                       "passive": sum(1 for s in sessions if s["mode"] == "passive"),
                       "active": sum(1 for s in sessions if s["mode"] == "active")}}


def telnet_session_detect(packets: Any) -> dict[str, Any]:
    """Detecta sessões Telnet em claro na captura própria.

    Agrupa fluxos TCP 23 e sinaliza negociação IAC, prompts de login e
    volume de dados em claro.
    """
    records = [r for r in _records(packets)
               if r["proto"] == "tcp" and (r["sport"] == 23 or r["dport"] == 23)]
    sessions: list[dict[str, Any]] = []
    for flow in _group_flows(records):
        payload = b"".join(r["payload"] for r in flow["packets"])
        text = payload.decode("utf-8", "replace")
        sessions.append({
            "src": flow["src"], "dst": flow["dst"],
            "sport": flow["sport"], "dport": flow["dport"],
            "packets": len(flow["packets"]),
            "bytes": flow["bytes"],
            "start": flow["start"], "end": flow["end"],
            "has_iac": b"\xff" in payload,
            "login_prompt": bool(re.search(r"(?i)login:\s*$|Password:\s*$", text)),
        })
    return {"sessions": sessions,
            "totals": {"sessions": len(sessions),
                       "with_login_prompt": sum(1 for s in sessions if s["login_prompt"])}}


def smtp_cleartext_detect(packets: Any) -> dict[str, Any]:
    """Detecta SMTP sem STARTTLS na captura própria.

    Por fluxo (portas 25/587): sinaliza AUTH ou MAIL FROM antes de
    STARTTLS, ou servidor que não anuncia STARTTLS no EHLO.
    """
    records = [r for r in _records(packets)
               if r["proto"] == "tcp" and (r["sport"] in (25, 587) or r["dport"] in (25, 587))]
    findings: list[dict[str, Any]] = []
    for flow in _group_flows(records):
        server_port = 25 if 25 in (flow["sport"], flow["dport"]) else 587
        client_lines: list[str] = []
        server_lines: list[str] = []
        events: list[tuple[float, str, str]] = []
        for record in flow["packets"]:
            text = record["payload"].decode("utf-8", "replace")
            if not text.strip():
                continue
            if record["sport"] == server_port:
                server_lines.append(text)
                for line in text.splitlines():
                    events.append((record["ts"], "server", line.strip()))
            else:
                client_lines.append(text)
                for line in text.splitlines():
                    events.append((record["ts"], "client", line.strip()))
        server_text = "\n".join(server_lines)
        advertises_starttls = bool(re.search(r"(?im)^250[ -].*STARTTLS", server_text))
        starttls_at: float | None = None
        auth_at: float | None = None
        mail_at: float | None = None
        for ts, side, line in sorted(events):
            upper = line.upper()
            if side == "client" and upper.startswith("STARTTLS"):
                starttls_at = ts if starttls_at is None else starttls_at
            if side == "client" and upper.startswith("AUTH"):
                auth_at = ts if auth_at is None else auth_at
            if side == "client" and upper.startswith("MAIL FROM"):
                mail_at = ts if mail_at is None else mail_at
        reasons: list[str] = []
        if auth_at is not None and (starttls_at is None or auth_at < starttls_at):
            reasons.append("AUTH_BEFORE_STARTTLS")
        if mail_at is not None and (starttls_at is None or mail_at < starttls_at):
            reasons.append("MAIL_BEFORE_STARTTLS")
        if auth_at is not None and not advertises_starttls:
            reasons.append("NO_STARTTLS_ADVERTISED")
        if reasons:
            findings.append({
                "src": flow["src"], "dst": flow["dst"],
                "sport": flow["sport"], "dport": flow["dport"],
                "server_port": server_port,
                "advertises_starttls": advertises_starttls,
                "starttls_used": starttls_at is not None,
                "reasons": reasons,
            })
    return {"findings": findings, "totals": {"findings": len(findings)}}


def fragment_overlap_detect(packets: Any) -> dict[str, Any]:
    """Detecta fragmentos IP sobrepostos, típico de evasão.

    Agrupa fragmentos por (origem, destino, id, protocolo) e verifica
    interseção entre intervalos de bytes. Aceita registros com campos
    de fragmento ou bytes pcap.
    """
    records = [r for r in _records(packets) if r["frag_id"] is not None]
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        key = (record["src"], record["dst"], record["frag_id"], record["proto"])
        groups[key].append(record)
    findings: list[dict[str, Any]] = []
    for (src, dst, frag_id, proto), members in groups.items():
        ranges: list[tuple[int, int, float]] = []
        for record in members:
            offset = record["frag_offset"] or 0
            length = (record["ip_len"] or 0)
            header = 20 if record["ip_version"] == 4 else 40
            payload_len = max(length - header, 0) if length else len(record["payload"])
            ranges.append((offset, offset + payload_len, record["ts"]))
        ranges.sort()
        overlaps: list[dict[str, int]] = []
        for i, (start, end, _ts) in enumerate(ranges):
            for other_start, other_end, _ts2 in ranges[i + 1:]:
                if other_start < end and other_end > start:
                    overlaps.append({"start": max(start, other_start),
                                     "end": min(end, other_end)})
        if overlaps:
            findings.append({
                "src": src, "dst": dst, "frag_id": frag_id, "proto": proto,
                "fragments": len(members),
                "overlaps": overlaps,
            })
    return {"findings": findings,
            "totals": {"fragmented_datagrams": len(groups),
                       "overlapping": len(findings)}}


# ---------------------------------------------------------------------------
# MQTT
# ---------------------------------------------------------------------------

def _mqtt_varint(data: bytes, offset: int) -> tuple[int, int] | None:
    """Inteiro de comprimento variável MQTT: (valor, próximo offset)."""
    value = 0
    multiplier = 1
    pos = offset
    while pos < len(data) and pos - offset < 4:
        byte = data[pos]
        value += (byte & 0x7F) * multiplier
        multiplier *= 128
        pos += 1
        if not byte & 0x80:
            return value, pos
    return None


def _mqtt_string(data: bytes, offset: int) -> tuple[str, int] | None:
    """String MQTT (2 bytes de tamanho + UTF-8)."""
    if offset + 2 > len(data):
        return None
    length = struct.unpack_from(">H", data, offset)[0]
    start = offset + 2
    if start + length > len(data):
        return None
    return data[start:start + length].decode("utf-8", "replace"), start + length


def mqtt_inventory(packets: Any) -> dict[str, Any]:
    """Inventaria brokers e tópicos MQTT vistos na captura.

    Decodifica CONNECT (cliente), PUBLISH (tópico) e SUBSCRIBE (filtros)
    em fluxos TCP 1883. A porta 8883 (MQTT/TLS) é apenas contada.
    """
    records = [r for r in _records(packets)
               if r["proto"] == "tcp" and (r["sport"] in (1883, 8883) or r["dport"] in (1883, 8883))]
    brokers: dict[str, dict[str, Any]] = {}
    tls_flows = 0
    for flow in _group_flows(records):
        port = 1883 if 1883 in (flow["sport"], flow["dport"]) else 8883
        broker = flow["dst"] if flow["dport"] == port else flow["src"]
        if port == 8883:
            tls_flows += 1
            brokers.setdefault(broker, {"broker": broker, "port": 8883,
                                        "clients": set(), "topics": set(),
                                        "tls_only": True})
            continue
        # Só o sentido cliente -> servidor (dport 1883) tem CONNECT/PUBLISH.
        payload = b"".join(
            r["payload"] for r in flow["packets"] if r["dport"] == port)
        entry = brokers.setdefault(broker, {"broker": broker, "port": 1883,
                                            "clients": set(), "topics": set(),
                                            "tls_only": False})
        pos = 0
        while pos < len(payload):
            packet_type = payload[pos] >> 4
            parsed = _mqtt_varint(payload, pos + 1)
            if parsed is None:
                break
            remaining, body_start = parsed
            body_end = body_start + remaining
            if body_end > len(payload):
                break
            body = payload[body_start:body_end]
            if packet_type == 1 and len(body) >= 10:  # CONNECT
                parsed_name = _mqtt_string(body, 0)
                if parsed_name is not None:
                    _name, after = parsed_name
                    client = _mqtt_string(body, after + 4)
                    if client is not None:
                        entry["clients"].add(client[0])
            elif packet_type == 3:  # PUBLISH
                parsed_topic = _mqtt_string(body, 0)
                if parsed_topic is not None:
                    entry["topics"].add(parsed_topic[0])
            elif packet_type == 8:  # SUBSCRIBE
                topic_pos = 2
                while topic_pos < len(body):
                    parsed_topic = _mqtt_string(body, topic_pos)
                    if parsed_topic is None:
                        break
                    topic, topic_pos = parsed_topic
                    entry["topics"].add(topic)
                    topic_pos += 1  # QoS byte
            pos = body_end
    result = [{
        "broker": entry["broker"], "port": entry["port"],
        "clients": sorted(entry["clients"]), "topics": sorted(entry["topics"]),
        "tls_only": entry["tls_only"],
    } for entry in sorted(brokers.values(), key=lambda e: e["broker"])]
    return {
        "brokers": result,
        "totals": {"brokers": len(result),
                   "clients": sum(len(b["clients"]) for b in result),
                   "topics": sum(len(b["topics"]) for b in result),
                   "tls_flows": tls_flows},
    }
