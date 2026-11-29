"""Offline tests for the G-0518..G-0534 protocol metadata module."""

from __future__ import annotations

import struct
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.net_protocol_forensics import (
    arp_analysis,
    classify_flows,
    content_length_mismatches,
    conversation_matrix,
    dhcp_leases,
    dhcp_transactions,
    endpoint_pivot,
    expired_certificates,
    http2_metadata,
    http_header_analysis,
    persistent_connections,
    quic_metadata,
    sankey_zones,
    tls_certificate_inventory,
    tls_client_hello_observations,
)

SRC = bytes([192, 0, 2, 1])
DST = bytes([198, 51, 100, 2])
CLIENT_MAC = bytes.fromhex("001122334455")
OTHER_MAC = bytes.fromhex("66778899aabb")
OBSERVED = datetime(2023, 6, 1, tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# Synthetic packet builders
# ---------------------------------------------------------------------------


def ip_packet(protocol: int, payload: bytes, source: bytes = SRC, destination: bytes = DST) -> bytes:
    header = struct.pack(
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
    return header + payload


def tcp(
    payload: bytes = b"",
    *,
    timestamp: float = 100.0,
    sport: int = 50000,
    dport: int = 443,
    seq: int = 1,
    ack: int = 1,
    flags: int = 0x10,
    source: bytes = SRC,
    destination: bytes = DST,
) -> tuple:
    segment = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0) + payload
    return timestamp, 101, ip_packet(6, segment, source, destination)


def udp(
    payload: bytes,
    *,
    timestamp: float = 100.0,
    sport: int = 12345,
    dport: int = 443,
    source: bytes = SRC,
    destination: bytes = DST,
) -> tuple:
    datagram = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    return timestamp, 101, ip_packet(17, datagram, source, destination)


def der(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        length = bytes([len(content)])
    elif len(content) < 256:
        length = bytes([0x81, len(content)])
    else:
        length = b"\x82" + len(content).to_bytes(2, "big")
    return bytes([tag]) + length + content


def certificate(not_before: str, not_after: str, common_name: str = "www.example.test") -> bytes:
    time = der(0x17, not_before.encode()) + der(0x17, not_after.encode())
    validity = der(0x30, time)
    name = der(0x30, der(0x31, der(0x30, der(0x06, bytes.fromhex("550403")) + der(0x0C, common_name.encode()))))
    algorithm = der(0x30, der(0x06, bytes.fromhex("2b6570")))  # Ed25519
    spki = der(0x30, algorithm + der(0x03, b"\x00\x01"))
    tbs = der(
        0x30,
        der(0x02, b"\x01")
        + algorithm
        + name
        + validity
        + name
        + spki,
    )
    return der(0x30, tbs + algorithm + der(0x03, b"\x00\x00"))


def tls_record(kind: int, body: bytes) -> bytes:
    return bytes([kind, 3, 3]) + len(body).to_bytes(2, "big") + body


def extension(kind: int, data: bytes) -> bytes:
    return struct.pack(">HH", kind, len(data)) + data


def client_hello(
    *,
    sni: str | None = None,
    alpn: list[str] | None = None,
    versions: list[int] | None = None,
    ech: bytes | None = None,
) -> bytes:
    body = b"\x03\x03" + bytes(32) + b"\x00"
    suites = struct.pack(">H", 0x1301) + struct.pack(">H", 0x1302)
    body += len(suites).to_bytes(2, "big") + suites + b"\x01\x00"
    extensions = b""
    if sni is not None:
        host = sni.encode("ascii")
        entry = b"\x00" + len(host).to_bytes(2, "big") + host
        extensions += extension(0, len(entry).to_bytes(2, "big") + entry)
    if alpn:
        entries = b"".join(bytes([len(name)]) + name.encode() for name in alpn)
        extensions += extension(16, len(entries).to_bytes(2, "big") + entries)
    if versions:
        values = b"".join(struct.pack(">H", value) for value in versions)
        extensions += extension(43, bytes([len(values)]) + values)
    if ech is not None:
        extensions += extension(0xFE0D, ech)
    body += len(extensions).to_bytes(2, "big") + extensions
    return tls_record(22, b"\x01" + len(body).to_bytes(3, "big") + body)


def certificate_message(*certificates: bytes) -> bytes:
    body = b"".join(len(item).to_bytes(3, "big") + item for item in certificates)
    certificate_list = len(body).to_bytes(3, "big") + body
    return tls_record(22, b"\x0b" + len(certificate_list).to_bytes(3, "big") + certificate_list)


def ech_outer(public_name: bytes = b"public.example.test") -> bytes:
    blob = b"\x00" + struct.pack(">HHH", 0x1301, 0x0020, 1)
    for value in (b"key", b"enc", public_name):
        blob += len(value).to_bytes(2, "big") + value
    return blob


def hpack_literal(name: str, value: str, *, indexed_name: int | None = None, incremental: bool = False) -> bytes:
    prefix = 0x40 if incremental else 0x00
    out = bytearray([prefix | (indexed_name or 0)])
    if indexed_name is None:
        raw = name.encode()
        out.append(len(raw))
        out.extend(raw)
    raw = value.encode()
    out.append(len(raw))
    out.extend(raw)
    return bytes(out)


def http2_frame(kind: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack(">I", stream_id) + payload


HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def dhcp(op: int, xid: bytes, options: bytes, *, yiaddr: bytes = bytes(4)) -> bytes:
    buffer = bytearray(240)
    buffer[0] = op
    buffer[1] = 1
    buffer[2] = 6
    buffer[4:8] = xid
    buffer[16:20] = yiaddr
    buffer[28:34] = CLIENT_MAC
    buffer[236:240] = b"\x63\x82\x53\x63"
    buffer.extend(options + b"\xff")
    return bytes(buffer)


def dhcp_option(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def arp_frame(opcode: int, sender_mac: bytes, sender_ip: bytes, target_mac: bytes, target_ip: bytes) -> bytes:
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, opcode)
    arp += sender_mac + sender_ip + target_mac + target_ip
    return bytes(6) + bytes(6) + b"\x08\x06" + arp


def classic_pcap(frames: list[tuple[float, bytes]], linktype: int = 1) -> bytes:
    out = [b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype)]
    for timestamp, frame in frames:
        seconds = int(timestamp)
        fraction = int(round((timestamp - seconds) * 1_000_000))
        out.append(struct.pack("<IIII", seconds, fraction, len(frame), len(frame)) + frame)
    return b"".join(out)


# ---------------------------------------------------------------------------
# TLS (G-0518, G-0519, G-0520)
# ---------------------------------------------------------------------------


class TLSTests(unittest.TestCase):
    def test_sni_is_recorded_when_client_hello_is_cleartext(self):
        observations = tls_client_hello_observations(
            [tcp(client_hello(sni="secret.example.test"))]
        )
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["sni"], "secret.example.test")
        self.assertFalse(observations[0]["sni_encrypted"])
        self.assertEqual(observations[0]["cipher_suites"], ["0x1301", "0x1302"])

    def test_absent_sni_is_not_invented(self):
        observations = tls_client_hello_observations([tcp(client_hello())])
        self.assertEqual(len(observations), 1)
        self.assertIsNone(observations[0]["sni"])
        self.assertTrue(observations[0]["sni_encrypted"])

    def test_ech_detection_uses_outer_metadata_only(self):
        observations = tls_client_hello_observations(
            [tcp(client_hello(sni="public.example.test", ech=ech_outer()))]
        )
        self.assertEqual(len(observations), 1)
        hello = observations[0]
        self.assertTrue(hello["ech"]["present"])
        self.assertTrue(hello["ech"]["outer"])
        self.assertEqual(hello["ech"]["kem_id"], "0x0020")
        self.assertEqual(hello["ech"]["public_key_length"], 3)
        self.assertTrue(hello["sni_encrypted"])
        self.assertEqual(hello["sni"], "public.example.test")

    def test_supported_versions_and_alpn_are_extracted(self):
        observations = tls_client_hello_observations(
            [tcp(client_hello(alpn=["h2", "http/1.1"], versions=[0x0303, 0x0304]))]
        )
        self.assertTrue(observations[0]["tls13_offered"])
        self.assertEqual(observations[0]["alpn"], ["h2", "http/1.1"])
        self.assertIsNone(observations[0]["ech"])
        self.assertEqual(observations[0]["supported_versions"], ["0x0303", "0x0304"])

    def test_certificate_expired_at_observation_time(self):
        der_cert = certificate("220101000000Z", "230101000000Z")
        packets = [
            tcp(certificate_message(der_cert), timestamp=100.0),
        ]
        expired = expired_certificates(packets, OBSERVED)
        self.assertEqual(len(expired), 1)
        self.assertEqual(expired[0]["subject_cn"], "www.example.test")
        self.assertTrue(expired[0]["expired"])
        self.assertEqual(expired[0]["not_after"], "2023-01-01T00:00:00Z")

    def test_certificate_valid_at_explicit_observation_time(self):
        der_cert = certificate("220101000000Z", "240101000000Z")
        packets = [tcp(certificate_message(der_cert))]
        self.assertEqual(expired_certificates(packets, OBSERVED), [])
        inventory = tls_certificate_inventory(packets, OBSERVED)
        self.assertEqual(len(inventory), 1)
        self.assertFalse(inventory[0]["expired"])
        self.assertFalse(inventory[0]["not_yet_valid"])
        self.assertEqual(inventory[0]["serial"], "01")

    def test_future_certificate_is_not_reported_as_expired(self):
        der_cert = certificate("250101000000Z", "260101000000Z")
        inventory = tls_certificate_inventory([tcp(certificate_message(der_cert))], OBSERVED)
        self.assertTrue(inventory[0]["not_yet_valid"])
        self.assertFalse(inventory[0]["expired"])

    def test_broken_certificate_is_reported_without_raising(self):
        packets = [tcp(certificate_message(b"\x30\x03\x02\x01\x01"))]
        inventory = tls_certificate_inventory(packets, OBSERVED)
        self.assertEqual(len(inventory), 1)
        self.assertIn("parse_error", inventory[0])


# ---------------------------------------------------------------------------
# HTTP/1.1 (G-0521, G-0524, G-0525)
# ---------------------------------------------------------------------------


class HTTP1Tests(unittest.TestCase):
    def test_headers_and_body_sizes_without_body_retention(self):
        request = b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"
        response = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"
            b"Authorization: Bearer top-secret\r\n\r\nhello"
        )
        packets = [
            tcp(request, dport=80, sport=50000, seq=1, timestamp=100.0),
            tcp(response, sport=80, dport=50000, seq=1, timestamp=101.0, source=DST, destination=SRC),
        ]
        report = http_header_analysis(packets)
        self.assertEqual(len(report["messages"]), 2)
        response_message = [item for item in report["messages"] if item["kind"] == "response"][0]
        self.assertEqual(response_message["headers"]["content-type"], "text/plain")
        self.assertEqual(response_message["headers"]["authorization"], "<redacted>")
        self.assertEqual(response_message["body_bytes_observed"], 5)
        self.assertEqual(response_message["content_length"], 5)
        self.assertFalse(response_message["length_mismatch"])
        blob = repr(report)
        self.assertNotIn("top-secret", blob)
        self.assertNotIn("hello", blob)

    def test_content_length_divergence_is_reported(self):
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"
        mismatches = content_length_mismatches(
            [tcp(response, sport=80, dport=50000, source=DST, destination=SRC)]
        )
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0]["content_length"], 10)
        self.assertEqual(mismatches[0]["observed"], 5)
        self.assertEqual(mismatches[0]["delta"], -5)
        self.assertFalse(mismatches[0]["body_complete"])

    def test_keepalive_and_multiple_requests_on_one_flow(self):
        first = b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n"
        second = b"GET /b HTTP/1.1\r\nHost: example.test\r\n\r\n"
        packets = [
            tcp(first, dport=80, sport=50000, seq=1, timestamp=100.0),
            tcp(second, dport=80, sport=50000, seq=1 + len(first), timestamp=101.0),
        ]
        flows = http_header_analysis(packets)["flows"]
        self.assertEqual(len(flows), 1)
        summary = next(iter(flows.values()))
        self.assertEqual(summary["requests"], 2)
        self.assertTrue(summary["persistent"])
        self.assertIn("keep-alive", summary["connection_values"])

    def test_connection_close_disables_persistence(self):
        request = b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n"
        summary = next(iter(http_header_analysis([tcp(request, dport=80)])["flows"].values()))
        self.assertFalse(summary["persistent"])

    def test_retransmission_is_not_counted_twice(self):
        request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"
        packets = [
            tcp(request, dport=80, seq=1, timestamp=100.0),
            tcp(request, dport=80, seq=1, timestamp=100.5),
        ]
        self.assertEqual(len(http_header_analysis(packets)["messages"]), 1)

    def test_stream_cap_is_reported(self):
        first = b"GET / HTTP/1.1\r\nX-Pad: " + b"a" * 40000
        second = b"a" * 40000 + b"\r\n\r\n"
        packets = [
            tcp(first, dport=80, seq=1, timestamp=100.0),
            tcp(second, dport=80, seq=1 + len(first), timestamp=101.0),
        ]
        report = http_header_analysis(packets)
        self.assertTrue(report["truncated_streams"])
        self.assertEqual(report["messages"], [])

    def test_invalid_packet_input_is_rejected(self):
        with self.assertRaises(ValidationError):
            http_header_analysis([(1.0, 101)])
        with self.assertRaises(ValidationError):
            http_header_analysis([(1.0, 999, b"unknown-linktype")])


# ---------------------------------------------------------------------------
# HTTP/2 (G-0522)
# ---------------------------------------------------------------------------


class HTTP2Tests(unittest.TestCase):
    def test_preface_frames_and_literal_headers(self):
        block = hpack_literal(":method", "GET", indexed_name=2)
        stream = (
            HTTP2_PREFACE
            + http2_frame(4, 0, 0, b"")
            + http2_frame(1, 0x04, 1, block)
            + http2_frame(0, 0x01, 1, b"abc")
        )
        result = http2_metadata([tcp(stream, dport=80)])
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0]["preface"])
        self.assertEqual(result[0]["data_bytes"], 3)
        self.assertEqual(result[0]["headers"][0]["name"], ":method")
        self.assertEqual(result[0]["headers"][0]["value"], "GET")
        self.assertEqual(result[0]["frames"][1], 1)

    def test_static_table_indexed_header(self):
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, bytes([0x88]))
        result = http2_metadata([tcp(stream, dport=80)])
        self.assertEqual(result[0]["headers"], [{"name": ":status", "value": "200", "indexed": True, "stream_id": 1}])

    def test_dynamic_table_reuse(self):
        first = hpack_literal("x-custom", "one", incremental=True)
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, first + bytes([0x80 | 62]))
        headers = http2_metadata([tcp(stream, dport=80)])[0]["headers"]
        self.assertEqual([item["value"] for item in headers], ["one", "one"])

    def test_continuation_frames_are_joined(self):
        block = hpack_literal("x-custom", "split-value")
        stream = HTTP2_PREFACE + http2_frame(1, 0x00, 1, block[:4]) + http2_frame(9, 0x04, 1, block[4:])
        headers = http2_metadata([tcp(stream, dport=80)])[0]["headers"]
        self.assertEqual(headers[0]["value"], "split-value")

    def test_incomplete_header_block_is_flagged(self):
        stream = HTTP2_PREFACE + http2_frame(1, 0x00, 1, hpack_literal("x", "y"))
        self.assertTrue(http2_metadata([tcp(stream, dport=80)])[0]["truncated"])

    def test_never_indexed_literal_and_table_size_update(self):
        block = b"\x20" + b"\x18\x03abc" + hpack_literal("x-other", "value2")
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, block)
        headers = http2_metadata([tcp(stream, dport=80)])[0]["headers"]
        self.assertEqual([item["name"] for item in headers], [":status", "x-other"])
        self.assertEqual(headers[0]["value"], "abc")

    def test_credential_headers_are_redacted(self):
        block = hpack_literal("authorization", "Bearer abc")
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, block)
        result = http2_metadata([tcp(stream, dport=80)])
        self.assertEqual(result[0]["headers"][0]["value"], "<redacted>")
        self.assertNotIn("Bearer abc", repr(result))

    def test_non_http2_stream_is_ignored(self):
        self.assertEqual(http2_metadata([tcp(b"GET / HTTP/1.1\r\n\r\n", dport=80)]), [])


# ---------------------------------------------------------------------------
# QUIC (G-0523)
# ---------------------------------------------------------------------------


class QUICTests(unittest.TestCase):
    def test_initial_long_header_metadata(self):
        payload = b"\xc0" + struct.pack(">I", 1) + bytes([8]) + bytes.fromhex("0011223344556677") + bytes([0]) + b"\x00" + b"\xde\xad\xbe\xef"
        result = quic_metadata([udp(payload, dport=443)])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["form"], "long")
        self.assertEqual(result[0]["packet_type"], "initial")
        self.assertEqual(result[0]["dcid"], "0011223344556677")
        self.assertEqual(result[0]["version"], "00000001")
        self.assertFalse(result[0]["decrypted"])
        self.assertNotIn("deadbeef", repr(result))

    def test_short_header_heuristic(self):
        result = quic_metadata([udp(b"\x40" + bytes(range(12)), sport=443, dport=50000)])
        self.assertEqual(result[0]["form"], "short")
        self.assertEqual(result[0]["confidence"], "medium")
        self.assertEqual(result[0]["packet_type"], "1-rtt")

    def test_random_udp_is_not_quic(self):
        self.assertEqual(quic_metadata([udp(b"hello", dport=5000)]), [])


# ---------------------------------------------------------------------------
# Classification and tables (G-0526..G-0529)
# ---------------------------------------------------------------------------


class TabulationTests(unittest.TestCase):
    def test_classification_groups_by_protocol_and_confidence(self):
        packets = [
            tcp(tls_record(22, b"\x01" + b""), dport=443, timestamp=100.0),
            tcp(b"GET / HTTP/1.1\r\n\r\n", dport=80, timestamp=101.0, sport=50001),
            udp(bytes.fromhex("0100") + struct.pack(">HHHH", 1, 0, 0, 0) + b"\x03www\x07example\x04test\x00\x00\x01\x00\x01", dport=53, timestamp=102.0),
        ]
        report = classify_flows(packets)
        labels = {item["protocol"] for item in report["flows"].values()}
        self.assertIn("tls", labels)
        self.assertIn("http/1.1", labels)
        self.assertIn("dns", labels)
        self.assertTrue(any(name.endswith("/high") for name in report["groups"]))

    def test_port_only_classification_has_medium_confidence(self):
        report = classify_flows([tcp(b"random", dport=443)])
        self.assertEqual(report["flows"][next(iter(report["flows"]))]["confidence"], "medium")

    def test_endpoint_pivot_buckets_activity(self):
        packets = [
            tcp(b"x", timestamp=100.0),
            tcp(b"x", timestamp=130.0),
            tcp(b"x", timestamp=250.0),
            tcp(b"x", timestamp=251.0),
        ]
        report = endpoint_pivot(packets, 60.0)
        row = next(row for row in report["rows"] if row["endpoint"] == "192.0.2.1")
        self.assertEqual(row["intervals"][60.0]["packets"], 1)
        self.assertEqual(row["intervals"][120.0]["packets"], 1)
        self.assertEqual(row["intervals"][240.0]["packets"], 2)
        self.assertEqual(row["packets"], 4)

    def test_endpoint_pivot_rejects_bad_interval(self):
        with self.assertRaises(ValidationError):
            endpoint_pivot([], 0)
        with self.assertRaises(ValidationError):
            endpoint_pivot([], float("inf"))

    def test_conversation_matrix_counts_both_directions(self):
        packets = [
            tcp(b"aaaa", timestamp=100.0),
            tcp(b"bb", timestamp=105.0, source=DST, destination=SRC, sport=443, dport=50000),
        ]
        report = conversation_matrix(packets)
        forward = next(row for row in report["rows"] if row["source"] == "192.0.2.1")
        backward = next(row for row in report["rows"] if row["source"] == "198.51.100.2")
        self.assertEqual(forward["packets"], 1)
        self.assertEqual(forward["bytes"], 44)  # 20 IP + 20 TCP + 4 payload
        self.assertEqual(backward["duration"], 0.0)
        self.assertEqual(report["sources"], ["192.0.2.1", "198.51.100.2"])

    def test_sankey_zones_links_and_local_artifacts(self):
        packets = [
            tcp(b"a" * 1024, timestamp=100.0),
            tcp(b"b" * 512, timestamp=101.0, source=DST, destination=SRC, sport=443, dport=50000),
        ]
        report = sankey_zones(
            packets,
            {"internal": ["192.0.2.0/24"], "dmz": ["198.51.100.0/24"]},
        )
        self.assertEqual(report["nodes"], ["dmz", "internal"])
        self.assertEqual(len(report["links"]), 2)
        self.assertIn("sankey-beta", report["mermaid"])
        self.assertIn("<svg", report["svg"])
        internal = next(link for link in report["links"] if link["source"] == "internal")
        self.assertEqual(internal["bytes"], 1064)  # 20 IP + 20 TCP + 1024 payload

    def test_sankey_zone_names_are_escaped(self):
        report = sankey_zones(
            [tcp(b"x")],
            {"in<ternal>": ["192.0.2.0/24"]},
        )
        self.assertIn("&lt;", report["svg"])
        self.assertNotIn("in<ternal>", report["svg"])

    def test_sankey_rejects_invalid_zones(self):
        with self.assertRaises(ValidationError):
            sankey_zones([], {"bad": ["not-a-cidr"]})
        with self.assertRaises(ValidationError):
            sankey_zones([], {"unassigned": ["192.0.2.0/24"]})


# ---------------------------------------------------------------------------
# Keepalive (G-0530)
# ---------------------------------------------------------------------------


class KeepaliveTests(unittest.TestCase):
    def test_http_persistence_is_detected_per_application(self):
        first = b"GET /a HTTP/1.1\r\nConnection: keep-alive\r\n\r\n"
        second = b"GET /b HTTP/1.1\r\n\r\n"
        packets = [
            tcp(first, dport=80, seq=1, timestamp=100.0),
            tcp(second, dport=80, seq=1 + len(first), timestamp=101.0),
        ]
        result = persistent_connections(packets)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0]["http_keepalive"])
        self.assertTrue(result[0]["connection_persistent"])
        self.assertEqual(result[0]["application"], "http/1.1")
        self.assertEqual(result[0]["requests"], 2)

    def test_repeated_zero_payload_acks_are_keepalive_candidates(self):
        packets = [
            tcp(b"data", dport=443, seq=1, timestamp=100.0),
            tcp(b"", dport=443, seq=500, timestamp=110.0),
            tcp(b"", dport=443, seq=500, timestamp=120.0),
            tcp(b"", dport=443, seq=500, timestamp=130.0),
        ]
        result = persistent_connections(packets)
        self.assertEqual(result[0]["tcp_keepalive_probes"], 2)


# ---------------------------------------------------------------------------
# DHCP (G-0531, G-0532)
# ---------------------------------------------------------------------------


class DHCPTests(unittest.TestCase):
    def test_dora_transaction_is_grouped_by_xid(self):
        xid = bytes.fromhex("aabbccdd")
        offered = bytes([10, 0, 0, 5])
        discover = dhcp(1, xid, dhcp_option(53, b"\x01") + dhcp_option(12, b"client"))
        offer = dhcp(2, xid, dhcp_option(53, b"\x02") + dhcp_option(51, struct.pack(">I", 3600)) + dhcp_option(54, bytes([10, 0, 0, 1])), yiaddr=offered)
        request = dhcp(1, xid, dhcp_option(53, b"\x03") + dhcp_option(50, offered) + dhcp_option(54, bytes([10, 0, 0, 1])))
        ack = dhcp(2, xid, dhcp_option(53, b"\x05") + dhcp_option(51, struct.pack(">I", 3600)) + dhcp_option(1, bytes([255, 255, 255, 0])) + dhcp_option(3, bytes([10, 0, 0, 1])) + dhcp_option(6, bytes([8, 8, 8, 8])), yiaddr=offered)
        packets = [
            udp(discover, sport=68, dport=67, timestamp=100.0),
            udp(offer, sport=67, dport=68, timestamp=101.0, source=DST, destination=SRC),
            udp(request, sport=68, dport=67, timestamp=102.0),
            udp(ack, sport=67, dport=68, timestamp=103.0, source=DST, destination=SRC),
        ]
        transactions = dhcp_transactions(packets)
        self.assertEqual(len(transactions), 1)
        transaction = transactions[0]
        self.assertEqual(transaction["message_types"], ["DISCOVER", "OFFER", "REQUEST", "ACK"])
        self.assertTrue(transaction["complete_dora"])
        self.assertEqual(transaction["client_mac"], "00:11:22:33:44:55")
        leases = dhcp_leases(packets)
        self.assertEqual(len(leases), 1)
        self.assertEqual(leases[0]["ip"], "10.0.0.5")
        self.assertEqual(leases[0]["lease_time"], 3600)
        self.assertEqual(leases[0]["state"], "acknowledged")
        self.assertEqual(leases[0]["end"], 103.0 + 3600)
        self.assertEqual(leases[0]["dns"], ["8.8.8.8"])

    def test_nak_does_not_create_a_lease(self):
        xid = bytes.fromhex("01020304")
        packets = [
            udp(dhcp(1, xid, dhcp_option(53, b"\x03")), sport=68, dport=67),
            udp(dhcp(2, xid, dhcp_option(53, b"\x06")), sport=67, dport=68, source=DST, destination=SRC),
        ]
        self.assertEqual(dhcp_leases(packets), [])
        self.assertEqual(dhcp_transactions(packets)[0]["message_types"], ["REQUEST", "NAK"])

    def test_renewal_increments_counter(self):
        xid = bytes.fromhex("0a0b0c0d")
        offered = bytes([10, 0, 0, 9])
        ack = dhcp(2, xid, dhcp_option(53, b"\x05") + dhcp_option(51, struct.pack(">I", 60)), yiaddr=offered)
        packets = [
            udp(ack, sport=67, dport=68, timestamp=100.0, source=DST, destination=SRC),
            udp(ack, sport=67, dport=68, timestamp=200.0, source=DST, destination=SRC),
        ]
        leases = dhcp_leases(packets)
        self.assertEqual(leases[0]["renewals"], 1)
        self.assertEqual(leases[0]["acknowledged_at"], 200.0)

    def test_non_dhcp_udp_is_ignored(self):
        self.assertEqual(dhcp_transactions([udp(b"hello", dport=9999)]), [])


# ---------------------------------------------------------------------------
# ARP (G-0533, G-0534)
# ---------------------------------------------------------------------------


class ARPTests(unittest.TestCase):
    def test_duplicate_replies_are_grouped(self):
        broadcast = bytes.fromhex("ffffffffffff")
        frames = [
            (100.0, arp_frame(2, CLIENT_MAC, SRC, OTHER_MAC, DST)),
            (101.0, arp_frame(2, CLIENT_MAC, SRC, broadcast, bytes([192, 0, 2, 9]))),
            (102.0, arp_frame(1, OTHER_MAC, DST, broadcast, SRC)),
        ]
        report = arp_analysis(classic_pcap(frames))
        self.assertEqual(len(report["frames"]), 3)
        self.assertEqual(len(report["duplicate_replies"]), 1)
        duplicate = report["duplicate_replies"][0]
        self.assertEqual(duplicate["sender_ip"], "192.0.2.1")
        self.assertEqual(duplicate["count"], 2)
        self.assertEqual(duplicate["timestamps"], [100.0, 101.0])

    def test_gratuitous_conflict_from_different_macs(self):
        broadcast = bytes.fromhex("ffffffffffff")
        frames = [
            (100.0, arp_frame(2, CLIENT_MAC, SRC, broadcast, SRC)),
            (101.0, arp_frame(2, OTHER_MAC, SRC, broadcast, SRC)),
        ]
        report = arp_analysis(classic_pcap(frames))
        self.assertEqual(len(report["gratuitous"]), 2)
        self.assertEqual(len(report["conflicts"]), 1)
        conflict = report["conflicts"][0]
        self.assertEqual(conflict["ip"], "192.0.2.1")
        self.assertEqual(conflict["macs"], ["00:11:22:33:44:55", "66:77:88:99:aa:bb"])

    def test_normal_request_reply_has_no_conflict(self):
        frames = [
            (100.0, arp_frame(1, CLIENT_MAC, SRC, bytes(6), DST)),
            (101.0, arp_frame(2, OTHER_MAC, DST, CLIENT_MAC, SRC)),
        ]
        report = arp_analysis(classic_pcap(frames))
        self.assertEqual(report["conflicts"], [])
        self.assertEqual(report["duplicate_replies"], [])
        self.assertEqual(report["gratuitous"], [])

    def test_non_arp_frames_are_skipped(self):
        frame = bytes(12) + b"\x08\x00" + ip_packet(17, b"hello")
        self.assertEqual(arp_analysis(classic_pcap([(100.0, frame)]))["frames"], [])

    def test_invalid_capture_is_rejected(self):
        with self.assertRaises(ValidationError):
            arp_analysis(b"garbage")


if __name__ == "__main__":
    unittest.main()
