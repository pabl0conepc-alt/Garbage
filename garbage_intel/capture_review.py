"""Revisão offline de capturas e logs derivados (G-0535 a G-0550).

Este módulo é **somente leitura e somente memória**: nunca abre socket, captura
tráfego, transmite pacotes, resolve nomes nem executa ferramentas externas.
Todas as funções consomem bytes de captura fornecidos pelo analista, tuplas
``(timestamp, linktype, pacote_ip)`` produzidas por
:func:`garbage_intel.pcap_offline.iter_packets`, ou arquivos locais de log.
A biblioteca padrão é a única dependência.

Nenhuma função guarda payloads nos resultados: apenas metadados observáveis.
O módulo não altera as APIs existentes nem registra rotas.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import math
import re
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ValidationError
from .pcap_offline import (
    _address,
    _as_bytes,
    _classic_endian,
    _flow_key,
    _ip_packet,
    _layer4,
    _pcapng_endian,
    _scan_classic,
    _scan_pcapng,
    _validate_linktype,
    validate_pcap,
)

# Limites explícitos: nada de leitura sem fim nem resultados ilimitados.
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_RESULTS = 10_000
MAX_ENDPOINTS = 64
MAX_FIELD_CHARS = 4096
MAX_FILTERS = 64
MAX_GAP_SECONDS = 86400.0
MIN_PLAUSIBLE_TS = 946_684_800.0  # 2000-01-01T00:00:00Z
MAX_PLAUSIBLE_TS = 4_102_444_800.0  # 2100-01-01T00:00:00Z
MAX_TLS_RECORD = 1 << 16

# Intervalos considerados "privados" para mascaramento (G-0549). A lista é
# explícita para não depender da política de is_private da versão do Python.
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])"
)

_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    4: "IPIP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-in-IPv4",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    103: "PIM",
    112: "VRRP",
    132: "SCTP",
}

# (versão IP, tipo) -> nome observável. Sem nomes de usuários ou organizações.
_ICMP_NAMES = {
    (4, 0): "echo-reply",
    (4, 3): "destination-unreachable",
    (4, 4): "source-quench",
    (4, 5): "redirect",
    (4, 8): "echo-request",
    (4, 9): "router-advertisement",
    (4, 10): "router-solicitation",
    (4, 11): "time-exceeded",
    (4, 12): "parameter-problem",
    (4, 13): "timestamp-request",
    (4, 14): "timestamp-reply",
    (6, 1): "destination-unreachable",
    (6, 2): "packet-too-big",
    (6, 3): "time-exceeded",
    (6, 4): "parameter-problem",
    (6, 128): "echo-request",
    (6, 129): "echo-reply",
    (6, 130): "mld-query",
    (6, 131): "mld-report",
    (6, 132): "mld-done",
    (6, 133): "router-solicitation",
    (6, 134): "router-advertisement",
    (6, 135): "neighbor-solicitation",
    (6, 136): "neighbor-advertisement",
    (6, 137): "redirect",
}
_ICMP_DIRECTIONS = {
    (4, 0): "reply",
    (4, 8): "request",
    (4, 3): "error",
    (4, 4): "control",
    (4, 5): "control",
    (4, 9): "advertisement",
    (4, 10): "request",
    (4, 11): "error",
    (4, 12): "error",
    (4, 13): "request",
    (4, 14): "reply",
    (6, 1): "error",
    (6, 2): "error",
    (6, 3): "error",
    (6, 4): "error",
    (6, 128): "request",
    (6, 129): "reply",
    (6, 130): "query",
    (6, 131): "report",
    (6, 132): "report",
    (6, 133): "request",
    (6, 134): "advertisement",
    (6, 135): "request",
    (6, 136): "reply",
    (6, 137): "control",
}

_ZEEK_FIELDS = {
    "conn": (
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    ),
    "dns": (
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "query", "qtype_name", "rcode_name", "answers", "TTLs",
    ),
    "http": (
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "method", "host", "uri", "status_code", "request_body_len",
        "response_body_len", "user_agent",
    ),
    "ssl": (
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "version", "cipher", "curve", "server_name", "validation_status",
        "cert_chain_fuids",
    ),
    "files": (
        "ts", "uid", "fuid", "id.orig_h", "id.resp_h", "mime_type", "filename",
        "total_bytes", "sha256", "source",
    ),
}
_ZEEK_HINTS = {
    "conn": frozenset({"id.orig_h", "id.resp_h", "conn_state"}),
    "dns": frozenset({"query", "qtype_name", "rcode_name"}),
    "http": frozenset({"method", "host", "uri", "status_code"}),
    "ssl": frozenset({"server_name", "version", "cipher"}),
    "files": frozenset({"fuid", "mime_type", "total_bytes"}),
}

_QUERY_FIELDS = frozenset(
    {
        "version",
        "protocol",
        "source",
        "destination",
        "source_port",
        "destination_port",
        "port",
        "min_bytes",
        "max_bytes",
        "after",
        "before",
        "interface",
        "linktype",
        "endpoint",
        "direction",
    }
)


# ---------------------------------------------------------------------------
# Entradas e auxiliares
# ---------------------------------------------------------------------------


def _clip(value: object) -> str:
    text = "-" if value is None else str(value)
    return text if len(text) <= MAX_FIELD_CHARS else text[:MAX_FIELD_CHARS] + "…"


def _to_int(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _to_float(value: object) -> float | None:
    try:
        result = float(str(value))
    except (TypeError, ValueError):
        return None
    return result if math.isfinite(result) else None


def _as_text_source(source: object) -> tuple[str, str]:
    """Aceita texto embutido, bytes, caminho local ou iterável de linhas."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValidationError("log excede o limite de tamanho")
        return raw.decode("utf-8", "replace"), "bytes"
    if isinstance(source, (str, Path)):
        path = Path(source)
        try:
            is_file = path.is_file()
        except OSError:
            is_file = False
        if is_file:
            size = path.stat().st_size
            if size > MAX_INPUT_BYTES:
                raise ValidationError("arquivo de log excede o limite de tamanho")
            return path.read_text(encoding="utf-8", errors="replace"), str(path)
        if isinstance(source, Path):
            raise ValidationError("arquivo de log não encontrado")
        if len(source) > MAX_INPUT_BYTES:
            raise ValidationError("log excede o limite de tamanho")
        return source, "inline"
    if isinstance(source, Iterable):
        lines: list[str] = []
        for index, line in enumerate(source):
            if index >= MAX_RECORDS:
                raise ValidationError(f"log excede {MAX_RECORDS} linhas")
            if isinstance(line, (bytes, bytearray, memoryview)):
                text = bytes(line).decode("utf-8", "replace")
            elif isinstance(line, str):
                text = line
            else:
                raise ValidationError(f"linha {index} do log não é texto")
            lines.append(_clip(text))
        return "\n".join(lines), "iterable"
    raise ValidationError("log deve ser texto, bytes, caminho ou iterável de linhas")


def _iter_packets_with_interface(data: bytes) -> Iterator[tuple[float, int, bytes, str]]:
    """Como ``iter_packets``, mas com o identificador de interface do PCAPNG."""
    raw = _as_bytes(data)
    report = validate_pcap(raw)
    if report["format"] == "pcap":
        endian, nanoseconds = _classic_endian(raw)
        for event in _scan_classic(raw, endian, nanoseconds):
            if event[0] != "packet":
                continue
            _, timestamp, linktype, frame = event
            packet = _ip_packet(frame, linktype)
            if packet is not None:
                yield timestamp, linktype, packet, "capture/0"
        return

    section = 0
    interfaces: list[dict] = []
    for event in _scan_pcapng(raw, _pcapng_endian(raw)):
        if event[0] == "section":
            section += 1
            interfaces = []
        elif event[0] == "interface":
            interfaces.append(event[1])
        elif event[0] == "packet":
            _, timestamp, linktype, frame = event
            matches = [item for item in interfaces if item["linktype"] == linktype]
            interface = (
                f"section{section}/interface{matches[-1]['id']}"
                if matches
                else f"section{section}/unknown"
            )
            packet = _ip_packet(frame, linktype)
            if packet is not None:
                yield timestamp, linktype, packet, interface


def _iter_packet_inputs(source: object) -> Iterator[tuple[float, int, bytes, str | None]]:
    """Normaliza captura bruta ou tuplas de pacotes para ``(ts, lt, ip, iface)``."""
    seen = 0

    def _emit(item: tuple[float, int, bytes, str | None]) -> tuple:
        nonlocal seen
        seen += 1
        if seen > MAX_RECORDS:
            raise ValidationError(f"entrada excede {MAX_RECORDS} pacotes")
        return item

    if isinstance(source, (bytes, bytearray, memoryview)):
        if len(source) > MAX_INPUT_BYTES:
            raise ValidationError("captura excede o limite de tamanho")
        for item in _iter_packets_with_interface(bytes(source)):
            yield _emit(item)
        return
    if isinstance(source, (str, dict)) or not isinstance(source, Iterable):
        raise ValidationError("entrada deve ser captura em bytes ou iterável de pacotes")
    for index, item in enumerate(source):
        if not isinstance(item, (tuple, list)) or len(item) not in (3, 4):
            raise ValidationError(
                f"pacote {index} deve ser (timestamp, linktype, pacote_ip[, interface])"
            )
        timestamp, linktype, payload = item[:3]
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
            raise ValidationError(f"pacote {index} tem timestamp inválido")
        timestamp = float(timestamp)
        if not math.isfinite(timestamp) or timestamp < 0:
            raise ValidationError(f"pacote {index} tem timestamp inválido")
        if isinstance(linktype, bool) or not isinstance(linktype, int):
            raise ValidationError(f"pacote {index} tem linktype inválido")
        _validate_linktype(linktype, f"pacote {index} linktype")
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise ValidationError(f"pacote {index} tem payload inválido")
        interface: str | None = None
        if len(item) == 4:
            if isinstance(item[3], bool) or not isinstance(item[3], (int, str)):
                raise ValidationError(f"pacote {index} tem interface inválida")
            interface = str(item[3])
        yield _emit((timestamp, linktype, bytes(payload), interface))


def _layer4_info(
    timestamp: float, linktype: int, packet: bytes, interface: str | None
) -> dict | None:
    parsed = _layer4(packet)
    if parsed is None:
        return None
    protocol, segment, source_raw, destination_raw = parsed
    version = packet[0] >> 4
    sport: int | None = None
    dport: int | None = None
    payload = segment
    if protocol == 6 and len(segment) >= 20:
        sport, dport = struct.unpack_from(">HH", segment, 0)
        header_length = (segment[12] >> 4) * 4
        if 20 <= header_length <= len(segment):
            payload = segment[header_length:]
    elif protocol == 17 and len(segment) >= 8:
        sport, dport, length = struct.unpack_from(">HHH", segment, 0)
        if 8 <= length <= len(segment):
            payload = segment[8:length]
        else:
            payload = segment[8:]
    return {
        "timestamp": timestamp,
        "linktype": linktype,
        "interface": interface,
        "version": version,
        "protocol": protocol,
        "source": _address(source_raw, version),
        "destination": _address(destination_raw, version),
        "source_port": sport,
        "destination_port": dport,
        "total_bytes": len(packet),
        "segment": segment,
        "payload": payload,
    }


def _positive_seconds(value: object, default: float, name: str) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} deve ser um número positivo")
    seconds = float(value)
    if not math.isfinite(seconds) or not 0 < seconds <= MAX_GAP_SECONDS:
        raise ValidationError(f"{name} deve estar entre 0 e {MAX_GAP_SECONDS:g}")
    return seconds


# ---------------------------------------------------------------------------
# G-0535 — ICMP/ICMPv6
# ---------------------------------------------------------------------------


def icmp_summary(packets: object) -> dict:
    """Conta mensagens ICMP/ICMPv6 por versão, tipo, código e direção."""
    messages: dict[str, dict] = {}
    total = 0
    truncated_endpoints = False
    for timestamp, linktype, packet, interface in _iter_packet_inputs(packets):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None:
            continue
        version, protocol, body = info["version"], info["protocol"], info["segment"]
        if (version == 4 and protocol != 1) or (version == 6 and protocol != 58):
            continue
        if len(body) < 4:
            continue
        kind, code = body[0], body[1]
        key = f"icmpv{version}/{kind}/{code}"
        entry = messages.get(key)
        if entry is None:
            entry = messages[key] = {
                "version": version,
                "type": kind,
                "code": code,
                "name": _ICMP_NAMES.get((version, kind), "unknown"),
                "direction": _ICMP_DIRECTIONS.get((version, kind), "other"),
                "packets": 0,
                "sources": [],
                "destinations": [],
            }
        entry["packets"] += 1
        total += 1
        for field, address in (("sources", info["source"]), ("destinations", info["destination"])):
            if address not in entry[field] and len(entry[field]) < MAX_ENDPOINTS:
                entry[field].append(address)
            elif address not in entry[field]:
                truncated_endpoints = True
        entry["sources"].sort()
        entry["destinations"].sort()
    limitations = [
        "Direção derivada da semântica do tipo ICMP; sem identidade de host local.",
        "Cabeçalhos ICMP truncados ou encapsulados não são interpretados.",
    ]
    if truncated_endpoints:
        limitations.append(f"Listas de endpoints limitadas a {MAX_ENDPOINTS} entradas.")
    return {
        "total": total,
        "messages": {key: messages[key] for key in sorted(messages)},
        "limitations": limitations,
    }


# ---------------------------------------------------------------------------
# G-0536 — IGMP/MLD
# ---------------------------------------------------------------------------


def _igmp_groups(body: bytes) -> tuple[list[str], bool]:
    """Extrai grupos de consultas/relatórios IGMP (v2 e v3).

    Em relatórios de associação v3 (tipo 0x22) o grupo está no registro que
    começa no byte 4 (tipo, reservado, contagem de fontes, grupo). Em consultas
    e relatórios v1/v2 o grupo está diretamente em ``body[4:8]``.
    """
    if len(body) < 8:
        return [], False
    if body[0] != 0x22:
        return [str(ipaddress.IPv4Address(body[4:8]))], False
    groups: list[str] = []
    offset = 4
    truncated = False
    while offset + 8 <= len(body):
        sources = int.from_bytes(body[offset + 2 : offset + 4], "big")
        groups.append(str(ipaddress.IPv4Address(body[offset + 4 : offset + 8])))
        end = offset + 8 + 4 * sources
        if end > len(body):
            truncated = True
            break
        offset = end
    return groups, truncated


def multicast_summary(packets: object) -> dict:
    """Resume consultas, relatórios e saídas IGMP/MLD observados."""
    result: dict[str, dict] = {
        "igmp": {"packets": 0, "by_type": defaultdict(int), "groups": defaultdict(int)},
        "mld": {"packets": 0, "by_type": defaultdict(int), "groups": defaultdict(int)},
        "limitations": [
            "Apenas multicast de camada 3 em claro; sem associação a interfaces.",
            "Grupos vazios (consulta geral) são registrados como 0.0.0.0/::.",
            "Relatórios v3 podem listar vários grupos; cada registro é contado.",
        ],
    }
    truncated_v3 = False
    for timestamp, linktype, packet, interface in _iter_packet_inputs(packets):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None:
            continue
        version, protocol, body = info["version"], info["protocol"], info["segment"]
        if version == 4 and protocol == 2 and len(body) >= 8:
            section = result["igmp"]
            kind = body[0]
            groups, truncated_v3_packet = _igmp_groups(body)
            truncated_v3 = truncated_v3 or truncated_v3_packet
            section["packets"] += 1
            section["by_type"][f"0x{kind:02x}"] += 1
            for group in groups:
                section["groups"][group] += 1
        elif version == 6 and protocol == 58 and len(body) >= 24 and body[0] in (130, 131, 132):
            section = result["mld"]
            kind = body[0]
            group = str(ipaddress.IPv6Address(body[8:24]))
            section["packets"] += 1
            section["by_type"][f"{kind}"] += 1
            section["groups"][group] += 1
    for name in ("igmp", "mld"):
        section = result[name]
        section["by_type"] = {key: section["by_type"][key] for key in sorted(section["by_type"])}
        section["groups"] = {key: section["groups"][key] for key in sorted(section["groups"])}
    if truncated_v3:
        result["limitations"].append("Registros de relatório IGMPv3 truncados não foram totalmente lidos.")
    return result


# ---------------------------------------------------------------------------
# G-0537 — Renegociação TLS
# ---------------------------------------------------------------------------


def _tls_records(payload: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset + 5 <= len(payload):
        content_type, _major, _minor, length = struct.unpack_from(">BBBH", payload, offset)
        if content_type not in (20, 21, 22, 23, 24) or length > MAX_TLS_RECORD:
            return
        start = offset + 5
        end = start + length
        if end > len(payload):
            return
        yield content_type, payload[start:end]
        offset = end


def tls_renegotiation(packets: object) -> dict:
    """Detecta indícios em claro de renegociação TLS por fluxo canônico."""
    flows: dict[str, dict] = {}
    for timestamp, _linktype, packet, interface in sorted(
        _iter_packet_inputs(packets), key=lambda item: item[0]
    ):
        info = _layer4_info(timestamp, _linktype, packet, interface)
        if info is None or info["protocol"] != 6:
            continue
        if info["source_port"] is None or info["destination_port"] is None:
            continue
        payload = info["payload"]
        if len(payload) < 5:
            continue
        key, endpoint_a, endpoint_b = _flow_key(
            info["source"], info["source_port"], info["destination"], info["destination_port"]
        )
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = {
                "flow": key,
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "client_hellos": 0,
                "server_hellos": 0,
                "application_data_records": 0,
                "versions": [],
                "indicators": [],
                "renegotiation_observed": False,
            }
        for content_type, record in _tls_records(payload):
            if content_type == 23:
                flow["application_data_records"] += 1
                continue
            if content_type != 22:
                continue
            offset = 0
            while offset + 4 <= len(record):
                handshake_type = record[offset]
                size = int.from_bytes(record[offset + 1 : offset + 4], "big")
                start = offset + 4
                end = start + size
                if end > len(record):
                    break
                if handshake_type == 1:
                    flow["client_hellos"] += 1
                    if end - start >= 2:
                        version = record[start : start + 2].hex()
                        if version not in flow["versions"]:
                            flow["versions"].append(version)
                    if flow["application_data_records"] or flow["client_hellos"] > 1:
                        flow["indicators"].append(
                            "ClientHello após dados de aplicação ou repetido no mesmo fluxo"
                        )
                elif handshake_type == 2:
                    flow["server_hellos"] += 1
                    if end - start >= 2:
                        version = record[start : start + 2].hex()
                        if version not in flow["versions"]:
                            flow["versions"].append(version)
                offset = end
        if flow["indicators"]:
            flow["renegotiation_observed"] = True
    for flow in flows.values():
        flow["versions"].sort()
        flow["indicators"] = sorted(set(flow["indicators"]))
    return {
        "flows": [flows[key] for key in sorted(flows)],
        "renegotiation_flows": sum(
            1 for flow in flows.values() if flow["renegotiation_observed"]
        ),
        "limitations": [
            "TLS 1.3 não suporta renegociação; ClientHello repetido pode ser nova conexão.",
            "Sem reassemblagem de stream: registros divididos entre pacotes podem ser perdidos.",
            "Sem chaves de sessão: application_data nunca é descriptografado.",
            "ClientHello criptografado (ECH) não expõe versão nem nome de servidor.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0538 — Logs Zeek
# ---------------------------------------------------------------------------


def _detect_zeek_type(fields: list[str], hint: str | None) -> str | None:
    if hint:
        return hint if hint in _ZEEK_FIELDS else None
    present = set(fields)
    scored = [
        (len(hints & present), name) for name, hints in _ZEEK_HINTS.items()
    ]
    best, name = max(scored, key=lambda item: (item[0], item[1]))
    return name if best >= 2 else None


def import_zeek_logs(
    source: object, log_type: str | None = None, max_records: int = MAX_RECORDS
) -> dict:
    """Importa logs TSV do Zeek preservando somente campos tipados e seguros."""
    if isinstance(max_records, bool) or not isinstance(max_records, int):
        raise ValidationError("max_records deve ser inteiro")
    if not 0 < max_records <= MAX_RECORDS:
        raise ValidationError(f"max_records deve estar entre 1 e {MAX_RECORDS}")
    if log_type is not None and log_type not in _ZEEK_FIELDS:
        raise ValidationError(
            f"log_type deve ser um de {', '.join(sorted(_ZEEK_FIELDS))}"
        )
    text, origin = _as_text_source(source)
    fields: list[str] = []
    records: list[dict] = []
    seen_type: str | None = log_type
    lines = 0
    skipped = 0
    more_records = False
    for raw_line in text.splitlines():
        lines += 1
        line = raw_line.rstrip("\r")
        if not line:
            continue
        if len(records) >= max_records:
            if line.startswith("#") or not fields:
                continue
            more_records = True
            break
        if line.startswith("#"):
            if line.startswith("#fields"):
                fields = [part.strip() for part in line.split("\t")[1:]]
                detected = _detect_zeek_type(fields, log_type)
                if detected:
                    seen_type = detected
            continue
        if not fields:
            skipped += 1
            continue
        values = line.split("\t")
        entry: dict[str, str] = {}
        for index, field in enumerate(fields):
            if index >= len(values):
                break
            if field in _ZEEK_FIELDS.get(seen_type or "", ()):
                entry[field] = _clip(values[index].strip())
        if not entry:
            skipped += 1
            continue
        normalized: dict[str, Any] = {"log": seen_type or "unknown", "data": entry}
        ts = _to_float(entry.get("ts"))
        if ts is not None:
            normalized["ts"] = ts
        for field in ("uid", "fuid", "query", "server_name", "mime_type", "conn_state"):
            if field in entry:
                normalized[field] = entry[field]
        for field in ("source_port", "destination_port"):
            mapped = "id.orig_p" if field == "source_port" else "id.resp_p"
            if mapped in entry:
                port = _to_int(entry[mapped])
                if port is not None and 0 <= port <= 65535:
                    normalized[field] = port
        for mapped, field in (("id.orig_h", "source"), ("id.resp_h", "destination")):
            if mapped in entry:
                normalized[field] = entry[mapped]
        for field in ("status_code", "total_bytes", "orig_bytes", "resp_bytes"):
            if field in entry:
                number = _to_int(entry[field])
                if number is not None:
                    normalized[field] = number
        records.append(normalized)
    return {
        "source": origin,
        "log_type": seen_type or "unknown",
        "fields": fields,
        "records": records,
        "total_lines": lines,
        "skipped": skipped,
        "truncated": more_records,
        "limitations": [
            "Corpos de requisição/resposta não são lidos; apenas comprimentos declarados.",
            "Logs sem cabeçalho #fields são ignorados.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0539 / G-0540 — Suricata EVE JSON
# ---------------------------------------------------------------------------


def _normalize_eve(obj: dict) -> dict:
    event: dict[str, Any] = {
        "event_type": _clip(obj.get("event_type", "unknown")),
        "timestamp": _clip(obj.get("timestamp", "")),
    }
    for key in ("flow_id", "src_ip", "dest_ip", "src_port", "dest_port", "proto"):
        if key in obj:
            value = obj[key]
            event[key] = _clip(value) if isinstance(value, (str, bytes)) else value
    alert = obj.get("alert")
    if isinstance(alert, dict):
        event["alert"] = {
            "signature_id": _clip(alert.get("signature_id", "")),
            "signature": _clip(alert.get("signature", "")),
            "category": _clip(alert.get("category", "")),
            "severity": alert.get("severity")
            if isinstance(alert.get("severity"), int)
            else None,
            "rev": alert.get("rev") if isinstance(alert.get("rev"), int) else None,
        }
    return event


def import_eve_json(source: object, max_records: int = MAX_RECORDS) -> dict:
    """Importa EVE JSON (JSONL) e agrupa alertas por signature ID."""
    if isinstance(max_records, bool) or not isinstance(max_records, int):
        raise ValidationError("max_records deve ser inteiro")
    if not 0 < max_records <= MAX_RECORDS:
        raise ValidationError(f"max_records deve estar entre 1 e {MAX_RECORDS}")
    text, origin = _as_text_source(source)
    events: list[dict] = []
    event_types: dict[str, int] = defaultdict(int)
    by_signature: dict[str, dict] = {}
    skipped = 0
    more_records = False
    for line in text.splitlines():
        if not line.strip():
            continue
        if len(events) >= max_records:
            try:
                extra = json.loads(line)
            except (ValueError, TypeError):
                continue
            more_records = isinstance(extra, dict)
            break
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        event = _normalize_eve(obj)
        events.append(event)
        event_types[event["event_type"]] += 1
        alert = event.get("alert")
        if event["event_type"] == "alert" and alert:
            sid = alert["signature_id"] or "unknown"
            group = by_signature.get(sid)
            if group is None:
                group = by_signature[sid] = {
                    "signature_id": sid,
                    "signature": alert["signature"],
                    "category": alert["category"],
                    "severity": alert["severity"],
                    "count": 0,
                    "first_seen": event["timestamp"],
                    "last_seen": event["timestamp"],
                    "flow_ids": [],
                }
            group["count"] += 1
            stamp = event["timestamp"]
            if stamp and (not group["first_seen"] or stamp < group["first_seen"]):
                group["first_seen"] = stamp
            if stamp and (not group["last_seen"] or stamp > group["last_seen"]):
                group["last_seen"] = stamp
            flow_id = event.get("flow_id")
            if flow_id is not None and flow_id not in group["flow_ids"]:
                group["flow_ids"].append(flow_id)
    return {
        "source": origin,
        "events": events,
        "event_types": {key: event_types[key] for key in sorted(event_types)},
        "alerts_by_signature": {key: by_signature[key] for key in sorted(by_signature)},
        "records": len(events),
        "skipped": skipped,
        "truncated": more_records,
        "limitations": [
            "Linhas inválidas são contadas em skipped; campos longos são truncados.",
            "Nenhum payload de alerta é preservado.",
        ],
    }


def correlate_eve(events: object) -> dict:
    """Correlaciona eventos EVE por flow_id mantendo cada evento individual."""
    if isinstance(events, dict):
        events = events.get("events", [])
    if isinstance(events, (str, bytes, bytearray, memoryview)) or not isinstance(
        events, Iterable
    ):
        raise ValidationError("events deve ser um iterável de registros EVE")
    grouped: dict[str, list[dict]] = defaultdict(list)
    for index, event in enumerate(events):
        if index >= MAX_RECORDS:
            raise ValidationError(f"eventos excedem {MAX_RECORDS} registros")
        if not isinstance(event, dict):
            raise ValidationError(f"evento {index} não é um objeto")
        flow_id = event.get("flow_id")
        key = "unassociated" if flow_id is None else str(flow_id)
        grouped[key].append(event)
    flows: list[dict] = []
    for key in sorted(grouped):
        items = grouped[key]
        stamps = sorted(item.get("timestamp", "") for item in items if item.get("timestamp"))
        event_types: dict[str, int] = defaultdict(int)
        signatures: set[str] = set()
        for item in items:
            event_types[str(item.get("event_type", "unknown"))] += 1
            alert = item.get("alert")
            if isinstance(alert, dict) and alert.get("signature_id") is not None:
                signatures.add(str(alert["signature_id"]))
        flows.append(
            {
                "flow_id": None if key == "unassociated" else key,
                "events": items,
                "event_count": len(items),
                "event_types": {name: event_types[name] for name in sorted(event_types)},
                "signature_ids": sorted(signatures),
                "first_seen": stamps[0] if stamps else None,
                "last_seen": stamps[-1] if stamps else None,
            }
        )
    return {
        "flows": flows,
        "total_events": sum(len(items) for items in grouped.values()),
    }


# ---------------------------------------------------------------------------
# G-0541 — Comparação de capturas
# ---------------------------------------------------------------------------


def _flow_index(source: object) -> dict[str, dict]:
    flows: dict[str, dict] = {}
    for timestamp, linktype, packet, interface in _iter_packet_inputs(source):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None or info["protocol"] not in (6, 17):
            continue
        if info["source_port"] is None or info["destination_port"] is None:
            continue
        key, endpoint_a, endpoint_b = _flow_key(
            info["source"], info["source_port"], info["destination"], info["destination_port"]
        )
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = {
                "flow": key,
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "protocol": "TCP" if info["protocol"] == 6 else "UDP",
                "packets": 0,
                "bytes": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
        flow["packets"] += 1
        flow["bytes"] += info["total_bytes"]
        flow["first_seen"] = min(flow["first_seen"], timestamp)
        flow["last_seen"] = max(flow["last_seen"], timestamp)
    return flows


def compare_captures(capture_a: object, capture_b: object) -> dict:
    """Lista fluxos presentes em apenas uma das duas capturas fornecidas."""
    first = _flow_index(capture_a)
    second = _flow_index(capture_b)
    keys_a, keys_b = set(first), set(second)
    return {
        "only_a": [first[key] for key in sorted(keys_a - keys_b)],
        "only_b": [second[key] for key in sorted(keys_b - keys_a)],
        "common": [first[key] for key in sorted(keys_a & keys_b)],
        "counts": {
            "capture_a": len(keys_a),
            "capture_b": len(keys_b),
            "only_a": len(keys_a - keys_b),
            "only_b": len(keys_b - keys_a),
            "common": len(keys_a & keys_b),
        },
        "limitations": [
            "Comparação por fluxo TCP/UDP bidirecional; ICMP e fragmentos não entram.",
            "Timestamps não são usados como identidade de fluxo.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0542 / G-0543 — Lacunas e timestamps
# ---------------------------------------------------------------------------


def _by_interface(source: object) -> dict[str, list[tuple]]:
    groups: dict[str, list[tuple]] = defaultdict(list)
    for item in _iter_packet_inputs(source):
        interface = item[3] or f"linktype/{item[1]}"
        groups[str(interface)].append(item)
    return groups


def capture_gaps(source: object, max_gap_seconds: float | None = None) -> dict:
    """Detecta intervalos sem pacotes por interface, em ordem de timestamp."""
    threshold = _positive_seconds(max_gap_seconds, 1.0, "max_gap_seconds")
    groups = _by_interface(source)
    reports: list[dict] = []
    for interface in sorted(groups):
        items = sorted(groups[interface], key=lambda item: item[0])
        gaps: list[dict] = []
        previous: float | None = None
        for timestamp, *_rest in items:
            if previous is not None and timestamp - previous > threshold:
                gaps.append(
                    {
                        "start": previous,
                        "end": timestamp,
                        "seconds": round(timestamp - previous, 6),
                    }
                )
            previous = timestamp
        reports.append(
            {
                "interface": interface,
                "packets": len(items),
                "first": items[0][0] if items else None,
                "last": items[-1][0] if items else None,
                "gaps": gaps,
                "max_gap": max((gap["seconds"] for gap in gaps), default=0.0),
            }
        )
    return {
        "threshold_seconds": threshold,
        "interfaces": reports,
        "total_gaps": sum(len(item["gaps"]) for item in reports),
        "limitations": [
            "Lacunas indicam ausência de pacotes observados, não perda confirmada.",
            "Entradas sem ID de interface são agrupadas por linktype.",
        ],
    }


def timestamp_report(source: object, max_jump_seconds: float | None = None) -> dict:
    """Valida timestamps PCAP e alerta sobre relógios e interfaces inconsistentes."""
    jump = _positive_seconds(max_jump_seconds, 3600.0, "max_jump_seconds")
    groups = _by_interface(source)
    interfaces: list[dict] = []
    alerts: list[str] = []
    for interface in sorted(groups):
        items = groups[interface]
        highest = -1.0
        previous: float | None = None
        out_of_order = 0
        forward_jumps = 0
        implausible = 0
        for timestamp, *_rest in items:
            if timestamp < highest:
                out_of_order += 1
            else:
                highest = timestamp
            if previous is not None:
                delta = timestamp - previous
                if delta < 0:
                    out_of_order += 1
                elif delta > jump:
                    forward_jumps += 1
            previous = timestamp
            if not MIN_PLAUSIBLE_TS <= timestamp <= MAX_PLAUSIBLE_TS:
                implausible += 1
        stamps = [item[0] for item in items]
        if out_of_order:
            alerts.append(f"{interface}: {out_of_order} timestamps fora de ordem")
        if forward_jumps:
            alerts.append(f"{interface}: {forward_jumps} saltos temporais acima de {jump:g}s")
        if implausible:
            alerts.append(f"{interface}: {implausible} timestamps fora do intervalo plausível")
        interfaces.append(
            {
                "interface": interface,
                "packets": len(items),
                "first": min(stamps) if stamps else None,
                "last": max(stamps) if stamps else None,
                "out_of_order": out_of_order,
                "forward_jumps": forward_jumps,
                "implausible": implausible,
            }
        )
    if len(interfaces) > 1:
        starts = [item["first"] for item in interfaces if item["first"] is not None]
        if starts and max(starts) - min(starts) > jump:
            alerts.append("interfaces com inícios de captura muito distantes (relógios divergentes)")
    return {
        "max_jump_seconds": jump,
        "interfaces": interfaces,
        "alerts": alerts,
        "plausible_range": [MIN_PLAUSIBLE_TS, MAX_PLAUSIBLE_TS],
        "limitations": [
            "Sem referência de relógio externo: desvio é apenas indício estatístico.",
            "PCAPNG sem interface declarada é agrupado por linktype.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0544 / G-0545 — Filtros salvos e consultas tipadas
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SavedFilter:
    """Filtro nomeado e reutilizável; não modifica o arquivo de captura."""

    name: str
    criteria: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "criteria": dict(self.criteria)}


def _validate_criteria(criteria: object) -> dict[str, Any]:
    if not isinstance(criteria, dict):
        raise ValidationError("critérios devem ser um dicionário")
    checked: dict[str, Any] = {}
    for name, value in criteria.items():
        if name not in _QUERY_FIELDS:
            raise ValidationError(f"campo de consulta desconhecido: {name}")
        if name in ("version",):
            if isinstance(value, bool) or value not in (4, 6):
                raise ValidationError("version deve ser 4 ou 6")
        elif name in ("protocol", "linktype"):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
                raise ValidationError(f"{name} deve ser inteiro entre 0 e 65535")
        elif name in ("source_port", "destination_port", "port"):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
                raise ValidationError(f"{name} deve ser inteiro entre 0 e 65535")
        elif name in ("source", "destination", "endpoint"):
            if not isinstance(value, str):
                raise ValidationError(f"{name} deve ser um endereço IP em texto")
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValidationError(f"{name} não é um endereço IP válido") from exc
        elif name in ("min_bytes", "max_bytes"):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"{name} deve ser inteiro não negativo")
        elif name in ("after", "before"):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValidationError(f"{name} deve ser timestamp numérico")
            if not math.isfinite(value) or value < 0:
                raise ValidationError(f"{name} deve ser timestamp finito e não negativo")
        elif name == "direction":
            if value not in ("from", "to"):
                raise ValidationError("direction deve ser 'from' ou 'to'")
        elif name == "interface":
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                raise ValidationError("interface deve ser texto ou inteiro")
        checked[name] = value
    if "direction" in checked and "endpoint" not in checked:
        raise ValidationError("direction requer o campo endpoint")
    return checked


def _matches(info: dict, criteria: dict[str, Any]) -> bool:
    for name, value in criteria.items():
        if name == "version" and info["version"] != value:
            return False
        if name == "protocol" and info["protocol"] != value:
            return False
        if name == "linktype" and info["linktype"] != value:
            return False
        if name == "source" and info["source"] != value:
            return False
        if name == "destination" and info["destination"] != value:
            return False
        if name == "source_port" and info["source_port"] != value:
            return False
        if name == "destination_port" and info["destination_port"] != value:
            return False
        if name == "port" and value not in (info["source_port"], info["destination_port"]):
            return False
        if name == "min_bytes" and info["total_bytes"] < value:
            return False
        if name == "max_bytes" and info["total_bytes"] > value:
            return False
        if name == "after" and info["timestamp"] <= value:
            return False
        if name == "before" and info["timestamp"] >= value:
            return False
        if name == "interface" and str(info["interface"]) != str(value):
            return False
        if name == "endpoint":
            if value not in (info["source"], info["destination"]):
                return False
            direction = criteria.get("direction")
            if direction == "from" and value != info["source"]:
                return False
            if direction == "to" and value != info["destination"]:
                return False
    return True


def _metadata(info: dict) -> dict:
    return {
        "timestamp": info["timestamp"],
        "linktype": info["linktype"],
        "interface": info["interface"],
        "version": info["version"],
        "protocol": info["protocol"],
        "source": info["source"],
        "destination": info["destination"],
        "source_port": info["source_port"],
        "destination_port": info["destination_port"],
        "bytes": info["total_bytes"],
    }


def query_packets(
    source: object, criteria: dict[str, Any], max_results: int = 1000
) -> dict:
    """Consulta pacotes com campos tipados e limite máximo de resultados."""
    checked = _validate_criteria(criteria)
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise ValidationError("max_results deve ser inteiro")
    if not 0 < max_results <= MAX_RESULTS:
        raise ValidationError(f"max_results deve estar entre 1 e {MAX_RESULTS}")
    matches: list[dict] = []
    total = 0
    for timestamp, linktype, packet, interface in _iter_packet_inputs(source):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None or not _matches(info, checked):
            continue
        total += 1
        if len(matches) < max_results:
            matches.append(_metadata(info))
    return {
        "criteria": checked,
        "matches": matches,
        "matched": total,
        "returned": len(matches),
        "truncated": total > len(matches),
        "max_results": max_results,
        "limitations": ["Nenhum payload é devolvido; somente metadados observáveis."],
    }


def apply_saved_filters(
    source: object,
    filters: object,
    max_results_per_filter: int = 1000,
) -> dict:
    """Aplica filtros nomeados sobre a captura sem reescrever o PCAP."""
    if isinstance(max_results_per_filter, bool) or not isinstance(
        max_results_per_filter, int
    ):
        raise ValidationError("max_results_per_filter deve ser inteiro")
    if not 0 < max_results_per_filter <= MAX_RESULTS:
        raise ValidationError(
            f"max_results_per_filter deve estar entre 1 e {MAX_RESULTS}"
        )
    if isinstance(filters, dict):
        saved = [
            SavedFilter(str(name), criteria) for name, criteria in filters.items()
        ]
    elif isinstance(filters, Iterable) and not isinstance(filters, (str, bytes)):
        saved = []
        for item in filters:
            if isinstance(item, SavedFilter):
                saved.append(item)
            elif isinstance(item, dict) and "name" in item and "criteria" in item:
                saved.append(SavedFilter(str(item["name"]), item["criteria"]))
            else:
                raise ValidationError("filtro deve ser SavedFilter ou {'name', 'criteria'}")
    else:
        raise ValidationError("filters deve ser dicionário ou iterável de filtros")
    if len(saved) > MAX_FILTERS:
        raise ValidationError(f"no máximo {MAX_FILTERS} filtros salvos")
    names = [item.name for item in saved]
    if len(set(names)) != len(names):
        raise ValidationError("nomes de filtros duplicados")
    validated = [SavedFilter(item.name, _validate_criteria(item.criteria)) for item in saved]
    # Uma única passada pelos pacotes alimenta todos os filtros.
    result: dict[str, dict] = {
        item.name: {"criteria": item.criteria, "matches": [], "matched": 0}
        for item in validated
    }
    considered = 0
    for timestamp, linktype, packet, interface in _iter_packet_inputs(source):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None:
            continue
        considered += 1
        for item in validated:
            entry = result[item.name]
            if not _matches(info, item.criteria):
                continue
            entry["matched"] += 1
            if len(entry["matches"]) < max_results_per_filter:
                entry["matches"].append(_metadata(info))
    for item in validated:
        entry = result[item.name]
        entry["returned"] = len(entry["matches"])
        entry["truncated"] = entry["matched"] > entry["returned"]
    return {
        "filters": result,
        "packets_considered": considered,
        "limitations": [
            "A captura não é modificada; os resultados são somente metadados.",
            "Filtros são aplicados em memória, sem sintaxe de captura executável.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0546 — Exportação de metadados (CSV/JSON/Parquet)
# ---------------------------------------------------------------------------

_EXPORT_COLUMNS = (
    "flow",
    "protocol",
    "endpoint_a",
    "endpoint_b",
    "source",
    "destination",
    "source_port",
    "destination_port",
    "packets",
    "bytes",
    "first_seen",
    "last_seen",
)


def _normalize_flows(flows: object) -> list[dict]:
    if isinstance(flows, dict) and "flows" in flows:
        flows = flows["flows"]
    if isinstance(flows, dict):
        flows = list(flows.values())
    if isinstance(flows, (str, bytes, bytearray, memoryview)) or not isinstance(
        flows, Iterable
    ):
        raise ValidationError("flows deve ser um iterável de dicionários")
    rows: list[dict] = []
    for index, flow in enumerate(flows):
        if not isinstance(flow, dict):
            raise ValidationError(f"fluxo {index} não é um dicionário")
        row = {column: "" for column in _EXPORT_COLUMNS}
        first = _clip(flow.get("endpoint_a", ""))
        second = _clip(flow.get("endpoint_b", ""))
        key = str(flow.get("flow", f"{first} <-> {second}" if first and second else ""))
        row["flow"] = key
        if " <-> " in key:
            first, second = key.split(" <-> ", 1)
            row["endpoint_a"], row["endpoint_b"] = first, second
            for endpoint, field in ((first, "source"), (second, "destination")):
                if ":" in endpoint:
                    address, port = endpoint.rsplit(":", 1)
                    row[field] = address
                    row["source_port" if field == "source" else "destination_port"] = port
        for column in _EXPORT_COLUMNS:
            if column in flow and flow[column] not in (None, ""):
                row[column] = flow[column]
        if not row["protocol"]:
            if any(flag in flow for flag in ("syn", "fin", "rst")):
                row["protocol"] = "TCP"
            elif "start" in flow and "end" in flow:
                row["protocol"] = "UDP"
        if len(rows) >= MAX_RECORDS:
            break
        for column in _EXPORT_COLUMNS:
            if isinstance(row[column], str):
                row[column] = _clip(row[column])
        rows.append(row)
    return rows


# --- Escritor Parquet mínimo (somente BYTE_ARRAY/PLAIN, sem compressão). ---

_TTYPES = {"bool": 1, "byte": 3, "i16": 4, "i32": 5, "i64": 6, "binary": 8, "list": 9, "struct": 12}


def _varint(out: bytearray, value: int) -> None:
    number = int(value)
    while True:
        byte = number & 0x7F
        number >>= 7
        if number:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return


def _zigzag(value: int) -> int:
    number = int(value)
    return (number << 1) ^ (number >> 63)


def _tstruct(fields: list[tuple[str, str, Any]]) -> bytes:
    """Serializa um struct no protocolo compacto do Thrift."""
    out = bytearray()
    last = 0
    for fid, kind, value in fields:
        if kind == "bool":
            type_id = 1 if value else 2
            delta = fid - last
            if 0 < delta <= 15:
                out.append((delta << 4) | type_id)
            else:
                out.append(type_id)
                _varint(out, _zigzag(fid))
            last = fid
            continue
        type_id = _TTYPES[kind]
        delta = fid - last
        if 0 < delta <= 15:
            out.append((delta << 4) | type_id)
        else:
            out.append(type_id)
            _varint(out, _zigzag(fid))
        last = fid
        if kind in ("i16", "i32", "i64"):
            _varint(out, _zigzag(value))
        elif kind == "byte":
            out.append(int(value) & 0xFF)
        elif kind == "binary":
            _varint(out, len(value))
            out.extend(value)
        elif kind == "struct":
            out.extend(value)
        elif kind == "list":
            element_kind, items = value
            count = len(items)
            header = ((count << 4) | _TTYPES[element_kind]) if count < 15 else (0xF0 | _TTYPES[element_kind])
            out.append(header)
            if count >= 15:
                _varint(out, count)
            for item in items:
                if element_kind in ("i16", "i32", "i64"):
                    _varint(out, _zigzag(item))
                elif element_kind == "binary":
                    _varint(out, len(item))
                    out.extend(item)
                elif element_kind == "struct":
                    out.extend(item)
                elif element_kind == "bool":
                    out.append(1 if item else 2)
                else:
                    raise ValidationError(f"tipo de lista não suportado: {element_kind}")
    out.append(0)  # stop
    return bytes(out)


def _parquet_bytes(columns: dict[str, list[Any]]) -> bytes:
    """Escreve um Parquet v1 válido usando apenas a biblioteca padrão."""
    names = list(columns)
    if not names:
        raise ValidationError("parquet requer ao menos uma coluna")
    for name in names:
        if not name or not isinstance(name, str):
            raise ValidationError("nomes de coluna devem ser textos não vazios")
    row_count = max((len(values) for values in columns.values()), default=0)
    schema = [_tstruct([(4, "binary", b"schema"), (5, "i32", len(names))])]
    schema.extend(
        _tstruct(
            [
                (1, "i32", 6),  # BYTE_ARRAY
                (3, "i32", 0),  # REQUIRED
                (4, "binary", name.encode("utf-8")),
                (6, "i32", 0),  # UTF8
            ]
        )
        for name in names
    )
    pages = bytearray()
    chunks: list[bytes] = []
    for name in names:
        data = bytearray()
        values = columns[name]
        for value in values:
            raw = str(value).encode("utf-8")
            data.extend(struct.pack("<I", len(raw)))
            data.extend(raw)
        header = _tstruct(
            [
                (1, "i32", 0),  # DATA_PAGE
                (2, "i32", len(data)),
                (3, "i32", len(data)),
                (
                    5,
                    "struct",
                    _tstruct(
                        [
                            (1, "i32", len(values)),
                            (2, "i32", 0),  # PLAIN
                            (3, "i32", 3),  # RLE (níveis)
                            (4, "i32", 3),  # RLE (níveis)
                        ]
                    ),
                ),
            ]
        )
        offset = len(pages)
        pages.extend(header)
        pages.extend(data)
        page_size = len(header) + len(data)
        metadata = _tstruct(
            [
                (1, "i32", 6),  # BYTE_ARRAY
                (2, "list", ("i32", [0])),  # PLAIN
                (3, "list", ("binary", [name.encode("utf-8")])),
                (4, "i32", 0),  # UNCOMPRESSED
                (5, "i64", len(values)),
                (6, "i64", page_size),
                (7, "i64", page_size),
                (9, "i64", offset),
            ]
        )
        chunks.append(_tstruct([(2, "i64", offset), (3, "struct", metadata)]))
    row_group = _tstruct(
        [
            (1, "list", ("struct", chunks)),
            (2, "i64", len(pages)),
            (3, "i64", row_count),
        ]
    )
    footer = _tstruct(
        [
            (1, "i32", 1),  # version
            (2, "list", ("struct", schema)),
            (3, "i64", row_count),
            (4, "list", ("struct", [row_group])),
            (6, "binary", b"garbage-intel/stdlib parquet"),
        ]
    )
    return b"PAR1" + bytes(pages) + footer + struct.pack("<I", len(footer)) + b"PAR1"


def _export_destination(destination: object) -> Path:
    """Validate an optional on-disk destination for metadata exports.

    Exports never target the evidence store or a symlink: the caller may pick
    any ordinary local path, but a path *named* ``evidence`` or a path under an
    ``evidence/`` directory is refused explicitly instead of overwriting case
    evidence (W4-WIRE-10 A4, R02-N2).  The resolved path itself must be checked:
    looking only at ``resolved.parent.parts`` lets ``<dir>/evidence`` through
    (it fails later with ``IsADirectoryError``) and also accepts a regular file
    named ``evidence``.
    """
    if not isinstance(destination, (str, Path)):
        raise ValidationError("destination deve ser um caminho local")
    path = Path(destination)
    if path.is_symlink():
        raise ValidationError("destination não pode ser um link simbólico")
    resolved = path.resolve()
    if any(part.lower() == "evidence" for part in resolved.parts):
        raise ValidationError("destination não pode ser evidence/ nem estar sob um diretório evidence/")
    return path


def export_flow_metadata(
    flows: object, format: str = "csv", destination: object = None
) -> str | bytes:
    """Exporta somente metadados de fluxo em CSV, JSON ou Parquet mínimo."""
    if format not in ("csv", "json", "parquet"):
        raise ValidationError("format deve ser 'csv', 'json' ou 'parquet'")
    rows = _normalize_flows(flows)
    if format == "csv":
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=_EXPORT_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _clip(row[key]) for key in _EXPORT_COLUMNS})
        output: str | bytes = buffer.getvalue()
    elif format == "json":
        output = json.dumps(rows, ensure_ascii=False, sort_keys=True, indent=2)
    else:
        columns = {
            column: [_clip(row[column]) for row in rows] for column in _EXPORT_COLUMNS
        }
        output = _parquet_bytes(columns)
    if destination is not None:
        path = _export_destination(destination)
        data = output.encode("utf-8") if isinstance(output, str) else output
        path.write_bytes(data)
    return output


# ---------------------------------------------------------------------------
# G-0547 — Proveniência de hashes
# ---------------------------------------------------------------------------


def provenance_hashes(capture: object, derived: object = None) -> dict:
    """Registra hash da captura original e de cada arquivo de log derivado."""
    raw = _as_bytes(capture)
    derived = derived or {}
    if not isinstance(derived, dict):
        raise ValidationError("derived deve ser um dicionário nome -> bytes/texto/caminho")
    if len(derived) > MAX_RECORDS:
        raise ValidationError(f"derived excede {MAX_RECORDS} entradas")
    result = {
        "capture_sha256": hashlib.sha256(raw).hexdigest(),
        "capture_sha512": hashlib.sha512(raw).hexdigest(),
        "capture_bytes": len(raw),
        "derived": [],
    }
    for key in sorted(derived, key=str):
        name = str(key)
        value = derived[key]
        if isinstance(value, (bytes, bytearray, memoryview)):
            data = bytes(value)
        elif isinstance(value, (str, Path)):
            path = Path(value)
            try:
                is_file = path.is_file()
            except OSError:
                is_file = False
            if is_file:
                if path.stat().st_size > MAX_INPUT_BYTES:
                    raise ValidationError(f"derivado {name} excede o limite de tamanho")
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    raise ValidationError(f"derivado {name} não pôde ser lido") from exc
            elif isinstance(value, Path):
                raise ValidationError(f"arquivo derivado não encontrado: {name}")
            else:
                data = value.encode("utf-8")
        else:
            raise ValidationError(f"derivado {name} deve ser bytes, texto ou caminho")
        if len(data) > MAX_INPUT_BYTES:
            raise ValidationError(f"derivado {name} excede o limite de tamanho")
        result["derived"].append(
            {
                "name": _clip(name),
                "sha256": hashlib.sha256(data).hexdigest(),
                "sha512": hashlib.sha512(data).hexdigest(),
                "bytes": len(data),
            }
        )
    return result


# ---------------------------------------------------------------------------
# G-0548 — Cobertura de protocolos
# ---------------------------------------------------------------------------


def protocol_coverage(packets: object) -> dict:
    """Relata protocolos reconhecidos e não reconhecidos na captura."""
    recognized: dict[str, int] = defaultdict(int)
    unrecognized: dict[str, int] = defaultdict(int)
    by_version: dict[str, int] = defaultdict(int)
    total = 0
    for timestamp, linktype, packet, interface in _iter_packet_inputs(packets):
        info = _layer4_info(timestamp, linktype, packet, interface)
        if info is None:
            continue
        total += 1
        by_version[f"ipv{info['version']}"] += 1
        number = info["protocol"]
        name = _PROTOCOLS.get(number)
        target = recognized if name else unrecognized
        target[name or f"protocol-{number}"] += 1
    recognized = {key: recognized[key] for key in sorted(recognized)}
    unrecognized = {key: unrecognized[key] for key in sorted(unrecognized)}
    recognized_packets = sum(recognized.values())
    return {
        "packets": total,
        "recognized": recognized,
        "unrecognized": unrecognized,
        "by_ip_version": {key: by_version[key] for key in sorted(by_version)},
        "coverage": {
            "recognized_packets": recognized_packets,
            "unrecognized_packets": sum(unrecognized.values()),
            "ratio": round(recognized_packets / total, 6) if total else 0.0,
        },
        "limitations": [
            "Classificação pelo número de protocolo IP; portas não afinam o resultado.",
            "Pacotes malformados e fragmentos não iniciais não são contados.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0549 — Mascaramento consistente
# ---------------------------------------------------------------------------


def _is_private(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in _PRIVATE_NETWORKS)


def _mask_text(text: str, mapping: dict[str, str], seed: str) -> str:
    def replace(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if not _is_private(candidate):
            return candidate
        token = mapping.get(candidate)
        if token is None:
            digest = hashlib.sha256(f"{seed}|{candidate}".encode("utf-8")).hexdigest()
            token = f"<private-v{ipaddress.ip_address(candidate).version}-{digest[:10]}>"
            mapping[candidate] = token
        return token

    text = _IPV4_RE.sub(replace, text)
    return _IPV6_RE.sub(replace, text)


def mask_private_addresses(
    value: object, mapping: dict[str, str] | None = None, seed: str = "garbage-offline"
) -> object:
    """Devolve uma cópia com endereços privados trocados por pseudônimos estáveis."""
    if mapping is None:
        mapping = {}
    if not isinstance(mapping, dict) or not isinstance(seed, str):
        raise ValidationError("mapping deve ser dict e seed deve ser texto")
    if isinstance(value, str):
        return _mask_text(value, mapping, seed)
    if isinstance(value, dict):
        return {
            (_mask_text(key, mapping, seed) if isinstance(key, str) else key): (
                mask_private_addresses(item, mapping, seed)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        masked = [mask_private_addresses(item, mapping, seed) for item in value]
        return tuple(masked) if isinstance(value, tuple) else masked
    if isinstance(value, (set, frozenset)):
        return {mask_private_addresses(item, mapping, seed) for item in value}
    return value


# ---------------------------------------------------------------------------
# G-0550 — Amostras sanitizadas geradas localmente
# ---------------------------------------------------------------------------


def _ipv4(protocol: int, payload: bytes, source: bytes, destination: bytes) -> bytes:
    return (
        struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(payload),
            1,
            0,
            64,
            protocol,
            0,
            source,
            destination,
        )
        + payload
    )


def _ipv6(protocol: int, payload: bytes, source: bytes, destination: bytes) -> bytes:
    return (
        struct.pack(">IHBB16s16s", 0x60000000, len(payload), protocol, 64, source, destination)
        + payload
    )


def _icmp(kind: int, code: int, body: bytes = b"") -> bytes:
    return struct.pack(">BBHHH", kind, code, 0, 0x1234, 1) + body


def _tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack(
        ">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 8192, 0, 0
    ) + payload


def _tls_handshake(kind: int, body: bytes) -> bytes:
    message = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(message)) + message


def _tls_application(payload: bytes) -> bytes:
    return b"\x17\x03\x03" + struct.pack(">H", len(payload)) + payload


def _classic_capture(packets: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray(b"\xd4\xc3\xb2\xa1")
    out.extend(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 101))
    for seconds, fraction, frame in packets:
        out.extend(struct.pack("<IIII", seconds, fraction, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


def build_sanitized_capture(name: str) -> bytes:
    """Gera um PCAP pequeno e sanitizado para testes de parser (G-0550).

    Os endereços pertencem a blocos de documentação (RFC 5737/RFC 3849).
    Nenhuma captura é baixada e nenhum tráfego real é necessário.
    """
    client = bytes([192, 0, 2, 1])
    server = bytes([192, 0, 2, 2])
    client6 = bytes.fromhex("20010db8000000000000000000000001")
    group6 = bytes.fromhex("ff020000000000000000000000000001")
    if name == "icmp":
        return _classic_capture(
            [
                (1, 0, _ipv4(1, _icmp(8, 0, b"ping"), client, server)),
                (1, 1000, _ipv4(1, _icmp(0, 0, b"ping"), server, client)),
                (1, 2000, _ipv4(1, _icmp(3, 3, b"\x00" * 8), server, client)),
            ]
        )
    if name == "multicast":
        igmp = struct.pack(">BBH4s", 0x16, 0, 0, bytes([239, 1, 2, 3]))
        mld = struct.pack(">BBHH", 131, 0, 0, 0) + b"\x00" * 2 + group6
        return _classic_capture(
            [
                (2, 0, _ipv4(2, igmp, client, server)),
                (2, 1000, _ipv6(58, mld, client6, group6)),
            ]
        )
    if name == "tls":
        hello = _tls_handshake(1, b"\x03\x03" + b"\x00" * 32)
        records = [
            (10, 0, _ipv4(6, _tcp(40000, 443, 0x02), client, server)),
            (10, 1000, _ipv4(6, _tcp(443, 40000, 0x12), server, client)),
            (10, 2000, _ipv4(6, _tcp(40000, 443, 0x10), client, server)),
            (10, 3000, _ipv4(6, _tcp(40000, 443, 0x18, hello), client, server)),
            (10, 4000, _ipv4(6, _tcp(40000, 443, 0x18, _tls_application(b"data")), client, server)),
            (10, 5000, _ipv4(6, _tcp(40000, 443, 0x18, hello), client, server)),
        ]
        return _classic_capture(records)
    if name == "mixed":
        return _classic_capture(
            [
                (3, 0, _ipv4(6, _tcp(50000, 80, 0x02), client, server)),
                (3, 1000, _ipv4(6, _tcp(80, 50000, 0x12), server, client)),
                (3, 2000, _ipv4(17, struct.pack(">HHHH", 53000, 53, 12, 0) + b"\x01\x00", client, server)),
                (3, 3000, _ipv4(1, _icmp(11, 0, b"\x00" * 8), server, client)),
            ]
        )
    raise ValidationError(
        f"amostra desconhecida: {name}; use icmp, multicast, tls ou mixed"
    )


__all__ = [
    "SavedFilter",
    "apply_saved_filters",
    "build_sanitized_capture",
    "capture_gaps",
    "compare_captures",
    "correlate_eve",
    "export_flow_metadata",
    "icmp_summary",
    "import_eve_json",
    "import_zeek_logs",
    "mask_private_addresses",
    "multicast_summary",
    "protocol_coverage",
    "provenance_hashes",
    "query_packets",
    "timestamp_report",
    "tls_renegotiation",
]
