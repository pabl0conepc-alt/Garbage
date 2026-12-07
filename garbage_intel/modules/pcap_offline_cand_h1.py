"""Detecção offline em captura (grupo H, lote H04) — candidatas.

Analisa pacotes já capturados e fornecidos pelo operador (bytes PCAP/
PCAPNG, tuplas ``(timestamp, linktype, pacote_ip)`` no formato de
``garbage_intel.pcap_offline.iter_packets`` ou lista de dicts
sintéticos com ``src``/``dst``/``sport``/``dport``/``flags``/``ttl``).
Detecta beaconing, varredura SYN, varredura lenta, anomalia de TTL e
tempestade de RST. Tudo offline, só biblioteca padrão, sem rede e sem
captura ao vivo.

Limitação LGPD: este módulo só analisa capturas da própria rede do
operador, já fornecidas por ele. Não resolve pessoas, não busca dados
pessoais e não faz doxxing; IPs aqui são identificadores de
infraestrutura da rede auditada.
"""

from __future__ import annotations

import ipaddress
import math
import re
import struct
from collections import defaultdict
from typing import Any, Iterable

from ..errors import ValidationError
from ..pcap_offline import _checked_packets, _layer4, ip_packet, iter_packets

__all__ = [
    "beaconing_detect",
    "syn_scan_detect",
    "slow_scan_detect",
    "ttl_anomaly_detect",
    "tcp_reset_storm_detect",
]

_MAX_PACKETS = 1_000_000
_MAX_TEXT = 256 * 1024 * 1024

#: TTL inicial típico por sistema operacional.
_OS_INITIAL_TTL = {
    "linux": 64, "android": 64, "macos": 64, "mac": 64, "ios": 64,
    "windows": 128, "cisco": 255, "solaris": 255, "freebsd": 64,
    "openbsd": 64, "netbsd": 64,
}
_TCP_FLAGS = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08,
              "ACK": 0x10, "URG": 0x20, "ECE": 0x40, "CWR": 0x80}


def _clean(text: Any, limit: int = 256) -> str:
    """Texto curto sem caracteres de controle."""
    import re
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


def _valid_ip(value: Any) -> str:
    """IP válido como string, ou ``""`` quando inválido."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, AttributeError):
        return ""


def _packet_ttl(packet: bytes) -> int | None:
    """TTL / hop limit de um pacote IP, ou None."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 9:
        return packet[8]
    if version == 6 and len(packet) >= 8:
        return packet[7]
    return None


def _tcp_from_raw(packet: bytes) -> dict[str, Any] | None:
    """Campos TCP de um pacote IP bruto, ou None se não for TCP."""
    parsed = _layer4(packet)
    if parsed is None or parsed[0] != 6:
        return None
    _, segment, source_raw, destination_raw = parsed
    if len(segment) < 20:
        return None
    sport, dport = struct.unpack_from(">HH", segment, 0)
    flags = segment[13]
    version = packet[0] >> 4
    address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return {
        "src": str(address(source_raw)), "dst": str(address(destination_raw)),
        "sport": sport, "dport": dport, "flags": flags,
        "ttl": _packet_ttl(packet), "proto": "tcp",
    }


def _normalize_packets(packets: Any) -> list[dict[str, Any]]:
    """Pacotes canônicos: ``{ts, src, dst, sport, dport, proto, flags, ttl}``.

    Aceita bytes PCAP/PCAPNG, tuplas ``(timestamp, linktype, pacote)``
    ou lista de dicts com campos de pacote. Pacotes não-IP ou não-TCP
    são mantidos com ``proto`` quando conhecido, mas sem flags TCP.
    """
    out: list[dict[str, Any]] = []
    if isinstance(packets, (bytes, bytearray, memoryview)):
        data = bytes(packets)
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"capture too large: max {_MAX_TEXT} bytes")
        raw = list(iter_packets(data))
        for timestamp, _linktype, packet in raw:
            entry = _tcp_from_raw(packet)
            if entry is None:
                continue
            entry["ts"] = float(timestamp)
            out.append(entry)
        return out
    if isinstance(packets, (str, dict)):
        raise TypeError("packets must be bytes, an iterable of tuples or a list of dicts")
    if not isinstance(packets, Iterable):
        raise TypeError("packets must be bytes, an iterable of tuples or a list of dicts")
    items = list(packets)
    if len(items) > _MAX_PACKETS:
        raise ValidationError(f"too many packets: max {_MAX_PACKETS}")
    if items and isinstance(items[0], dict):
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValidationError(f"packet {index} must be a dict")
            timestamp = _to_float(item.get("timestamp", item.get("ts")))
            if timestamp is None or timestamp < 0 or not math.isfinite(timestamp):
                raise ValidationError(f"packet {index} has an invalid timestamp")
            src = _valid_ip(item.get("src", item.get("source", item.get("source_ip", ""))))
            dst = _valid_ip(item.get("dst", item.get("destination", item.get("dest_ip", ""))))
            if not src or not dst:
                raise ValidationError(f"packet {index} needs valid src and dst IPs")
            flags_raw = item.get("flags", 0)
            if isinstance(flags_raw, str):
                flags = 0
                for name in re.split(r"[,\s+]+", flags_raw):
                    flags |= _TCP_FLAGS.get(name.strip().upper(), 0)
            else:
                flags = _to_int(flags_raw) or 0
            ttl = _to_int(item.get("ttl"))
            out.append({
                "ts": timestamp, "src": src, "dst": dst,
                "sport": _to_int(item.get("sport", item.get("src_port"))) or 0,
                "dport": _to_int(item.get("dport", item.get("dst_port"))) or 0,
                "proto": _clean(item.get("proto", item.get("protocol", "tcp")), 16).lower() or "tcp",
                "flags": flags, "ttl": ttl,
            })
        return out
    for timestamp, linktype, frame in _checked_packets(items):
        packet = ip_packet(frame, linktype)
        if packet is None:
            continue
        entry = _tcp_from_raw(packet)
        if entry is None:
            continue
        entry["ts"] = float(timestamp)
        out.append(entry)
    return out


def _mean(values: list[float]) -> float:
    """Média de uma lista não vazia."""
    return sum(values) / len(values)


def _stdev(values: list[float], mean: float) -> float:
    """Desvio padrão populacional."""
    if len(values) < 2:
        return 0.0
    return math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))


def beaconing_detect(packets: Any, min_count: int = 5, max_cv: float = 0.15,
                     min_interval_seconds: float = 1.0) -> dict[str, Any]:
    """Detecta conexões periódicas regulares típicas de beacon.

    Agrupa pacotes por (origem, destino, porta de destino) e mede os
    intervalos entre pacotes consecutivos. É beacon quando há ao menos
    ``min_count`` pacotes, intervalo médio >= ``min_interval_seconds``
    e coeficiente de variação (desvio/média) <= ``max_cv`` — ou seja,
    intervalos quase constantes, como um C2 que "telefona para casa".
    """
    if not isinstance(min_count, int) or min_count < 2:
        raise ValidationError("min_count must be an int >= 2")
    if max_cv < 0:
        raise ValidationError("max_cv must be >= 0")
    normalized = _normalize_packets(packets)
    groups: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for packet in normalized:
        groups[(packet["src"], packet["dst"], packet["dport"])].append(packet["ts"])
    beacons: list[dict[str, Any]] = []
    for (src, dst, dport), times in groups.items():
        times = sorted(times)
        if len(times) < min_count:
            continue
        intervals = [b - a for a, b in zip(times, times[1:]) if b - a > 0]
        if len(intervals) < min_count - 1:
            continue
        mean = _mean(intervals)
        if mean < min_interval_seconds:
            continue
        cv = _stdev(intervals, mean) / mean if mean else 0.0
        if cv <= max_cv:
            beacons.append({
                "src": src, "dst": dst, "dport": dport,
                "count": len(times),
                "mean_interval_seconds": round(mean, 3),
                "cv": round(cv, 4),
                "first_seen": times[0],
                "last_seen": times[-1],
            })
    beacons.sort(key=lambda b: (b["cv"], -b["count"]))
    return {
        "beacons": beacons,
        "totals": {"flows": len(groups), "beacons": len(beacons),
                   "packets": len(normalized)},
    }


def syn_scan_detect(packets: Any, min_syns: int = 10, min_ports: int = 5,
                    max_completion_ratio: float = 0.5) -> dict[str, Any]:
    """Detecta varredura SYN por taxa de SYNs sem completar handshake.

    Por origem, conta SYNs sem ACK, portas de destino distintas, hosts
    distintos e SYN-ACKs recebidos de volta. É varredura quando SYNs
    >= ``min_syns``, portas distintas >= ``min_ports`` e a fração de
    handshakes completados (SYN-ACK / SYN) <= ``max_completion_ratio``.
    """
    if not isinstance(min_syns, int) or min_syns < 1:
        raise ValidationError("min_syns must be an int >= 1")
    if not isinstance(min_ports, int) or min_ports < 1:
        raise ValidationError("min_ports must be an int >= 1")
    normalized = _normalize_packets(packets)
    syns: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "syn": 0, "ports": set(), "targets": set(), "synack": 0,
        "first_seen": None, "last_seen": None,
    })
    for packet in normalized:
        flags = packet["flags"]
        src = packet["src"]
        entry = syns[src]
        if entry["first_seen"] is None or packet["ts"] < entry["first_seen"]:
            entry["first_seen"] = packet["ts"]
        if entry["last_seen"] is None or packet["ts"] > entry["last_seen"]:
            entry["last_seen"] = packet["ts"]
        if flags & 0x02 and not flags & 0x10:
            entry["syn"] += 1
            entry["ports"].add(packet["dport"])
            entry["targets"].add(packet["dst"])
        if flags & 0x12 == 0x12:
            # SYN-ACK recebido: quem responde é o alvo; o scanner é o destino.
            responder = syns[packet["dst"]]
            responder["synack"] += 1
    scanners: list[dict[str, Any]] = []
    for src, stats in syns.items():
        if stats["syn"] < min_syns or len(stats["ports"]) < min_ports:
            continue
        ratio = stats["synack"] / stats["syn"] if stats["syn"] else 0.0
        if ratio > max_completion_ratio:
            continue
        scanners.append({
            "src": src,
            "syn_count": stats["syn"],
            "distinct_ports": len(stats["ports"]),
            "distinct_targets": len(stats["targets"]),
            "synack_count": stats["synack"],
            "completion_ratio": round(ratio, 3),
            "first_seen": stats["first_seen"],
            "last_seen": stats["last_seen"],
        })
    scanners.sort(key=lambda s: (-s["syn_count"], s["src"]))
    return {
        "scanners": scanners,
        "totals": {"sources": len(syns), "scanners": len(scanners),
                   "packets": len(normalized)},
    }


def slow_scan_detect(packets: Any, min_ports: int = 10, min_duration_seconds: float = 600.0,
                     max_rate_per_hour: float = 60.0) -> dict[str, Any]:
    """Detecta varredura lenta (low-and-slow) por padrão temporal.

    Por origem, conta SYNs sem ACK, portas distintas e a duração entre
    o primeiro e o último SYN. É varredura lenta quando há ao menos
    ``min_ports`` portas distintas ao longo de ao menos
    ``min_duration_seconds`` segundos, com taxa de portas por hora
    <= ``max_rate_per_hour`` — lenta demais para alarmes por taxa.
    """
    if not isinstance(min_ports, int) or min_ports < 1:
        raise ValidationError("min_ports must be an int >= 1")
    normalized = _normalize_packets(packets)
    per_src: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "ports": set(), "targets": set(), "syn": 0,
        "first_seen": None, "last_seen": None,
    })
    for packet in normalized:
        if not (packet["flags"] & 0x02 and not packet["flags"] & 0x10):
            continue
        entry = per_src[packet["src"]]
        entry["syn"] += 1
        entry["ports"].add(packet["dport"])
        entry["targets"].add(packet["dst"])
        if entry["first_seen"] is None or packet["ts"] < entry["first_seen"]:
            entry["first_seen"] = packet["ts"]
        if entry["last_seen"] is None or packet["ts"] > entry["last_seen"]:
            entry["last_seen"] = packet["ts"]
    slow: list[dict[str, Any]] = []
    for src, stats in per_src.items():
        if len(stats["ports"]) < min_ports:
            continue
        duration = (stats["last_seen"] or 0) - (stats["first_seen"] or 0)
        if duration < min_duration_seconds:
            continue
        rate = len(stats["ports"]) / (duration / 3600.0) if duration > 0 else 0.0
        if rate > max_rate_per_hour:
            continue
        slow.append({
            "src": src,
            "syn_count": stats["syn"],
            "distinct_ports": len(stats["ports"]),
            "distinct_targets": len(stats["targets"]),
            "duration_seconds": round(duration, 1),
            "ports_per_hour": round(rate, 2),
            "first_seen": stats["first_seen"],
            "last_seen": stats["last_seen"],
        })
    slow.sort(key=lambda s: (-s["distinct_ports"], s["src"]))
    return {
        "slow_scanners": slow,
        "totals": {"sources": len(per_src), "slow_scanners": len(slow),
                   "packets": len(normalized)},
    }


def ttl_anomaly_detect(packets: Any, os_ttl: Any = None) -> dict[str, Any]:
    """Sinaliza TTLs inconsistentes com o SO declarado do host.

    ``os_ttl`` é um dict origem -> SO (``"linux"``, ``"windows"``,
    ``"cisco"``...) ou origem -> TTL inicial esperado. Sem ele, a
    checagem é só de consistência interna: mesma origem com TTLs muito
    espalhados (> 20 de amplitude) é anomalia. Com SO declarado,
    anomalia é TTL acima do inicial (impossível) ou bem abaixo dele
    (mais de 30 saltos) ou amplitude > 20.
    """
    expected: dict[str, int] = {}
    if os_ttl is not None:
        if not isinstance(os_ttl, dict):
            raise TypeError("os_ttl must be a dict")
        for host, value in os_ttl.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                expected[_clean(host, 64)] = int(value)
            elif isinstance(value, str):
                ttl = _OS_INITIAL_TTL.get(value.strip().lower())
                if ttl is not None:
                    expected[_clean(host, 64)] = ttl
    normalized = _normalize_packets(packets)
    per_src: dict[str, list[int]] = defaultdict(list)
    for packet in normalized:
        if packet["ttl"] is not None:
            per_src[packet["src"]].append(packet["ttl"])
    anomalies: list[dict[str, Any]] = []
    for src, ttls in sorted(per_src.items()):
        reasons: list[str] = []
        spread = max(ttls) - min(ttls) if ttls else 0
        if spread > 20:
            reasons.append("TTL_SPREAD")
        initial = expected.get(src)
        if initial is not None:
            if max(ttls) > initial:
                reasons.append("TTL_ABOVE_INITIAL")
            if min(ttls) < initial - 30:
                reasons.append("TTL_TOO_LOW")
        if not reasons:
            continue
        anomalies.append({
            "src": src,
            "ttls": sorted(set(ttls)),
            "ttl_min": min(ttls),
            "ttl_max": max(ttls),
            "ttl_spread": spread,
            "expected_initial_ttl": initial,
            "packet_count": len(ttls),
            "reasons": reasons,
        })
    return {
        "anomalies": anomalies,
        "totals": {"sources": len(per_src), "anomalies": len(anomalies),
                   "packets": len(normalized)},
    }


def tcp_reset_storm_detect(packets: Any, window_seconds: float = 60.0,
                           min_rsts: int = 20) -> dict[str, Any]:
    """Detecta enxurrada de RSTs indicando varredura ou bloqueio.

    Conta RSTs por origem em janelas deslizantes de
    ``window_seconds`` segundos (janela ancorada no primeiro RST).
    É tempestade quando uma origem emite ao menos ``min_rsts`` RSTs
    dentro de uma janela.
    """
    if window_seconds <= 0:
        raise ValidationError("window_seconds must be > 0")
    if not isinstance(min_rsts, int) or min_rsts < 1:
        raise ValidationError("min_rsts must be an int >= 1")
    normalized = _normalize_packets(packets)
    per_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for packet in normalized:
        if packet["flags"] & 0x04:
            per_src[packet["src"]].append(packet)
    storms: list[dict[str, Any]] = []
    for src, rsts in per_src.items():
        rsts = sorted(rsts, key=lambda p: p["ts"])
        best: dict[str, Any] | None = None
        start = 0
        for end in range(len(rsts)):
            while rsts[end]["ts"] - rsts[start]["ts"] > window_seconds:
                start += 1
            count = end - start + 1
            if best is None or count > best["rst_count"]:
                window = rsts[start:end + 1]
                best = {
                    "src": src,
                    "rst_count": count,
                    "window_start": window[0]["ts"],
                    "window_end": window[-1]["ts"],
                    "window_seconds": round(window[-1]["ts"] - window[0]["ts"], 3),
                    "rate_per_second": round(count / window_seconds, 2),
                    "distinct_targets": len({p["dst"] for p in window}),
                    "distinct_ports": len({p["dport"] for p in window}),
                }
        if best is not None and best["rst_count"] >= min_rsts:
            storms.append(best)
    storms.sort(key=lambda s: (-s["rst_count"], s["src"]))
    return {
        "storms": storms,
        "totals": {"sources": len(per_src), "storms": len(storms),
                   "packets": len(normalized),
                   "total_rsts": sum(len(v) for v in per_src.values())},
    }
