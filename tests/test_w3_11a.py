"""Offline tests for the passive TCP/IP, DNS and TLS inspectors (G-0504..G-0517)."""

from __future__ import annotations

import socket
import struct
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.network_packets import (
    MAX_REASSEMBLED_BYTES,
    correlate_dns,
    dns_messages,
    dns_response_ttls,
    dns_truncation,
    dns_unanswered,
    ip_fragmentation,
    iter_ip_packets,
    reassemble_ip,
    tcp_closures,
    tcp_handshake_timing,
    tcp_options,
    tcp_retransmissions,
    tls_certificates,
    tls_extensions,
    tls_hellos,
    tls_negotiation,
)

SRC = bytes([192, 0, 2, 1])
DST = bytes([198, 51, 100, 2])
SRC6 = bytes.fromhex("20010db8000000000000000000000001")
DST6 = bytes.fromhex("20010db8000000000000000000000002")


def ipv4(
    payload: bytes,
    protocol: int,
    *,
    source: bytes = SRC,
    destination: bytes = DST,
    identification: int = 1,
    fragment: int = 0,
) -> bytes:
    return struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        identification,
        fragment,
        64,
        protocol,
        0,
        source,
        destination,
    ) + payload


def ipv6_pkt(
    payload: bytes,
    next_header: int,
    *,
    source: bytes = SRC6,
    destination: bytes = DST6,
) -> bytes:
    return (
        struct.pack(
            ">IHBB16s16s", 0x60000000, len(payload), next_header, 64, source, destination
        )
        + payload
    )


def tcp_segment(
    sport: int,
    dport: int,
    *,
    seq: int = 1,
    ack: int = 0,
    flags: int = 0,
    window: int = 8192,
    options: bytes = b"",
    payload: bytes = b"",
) -> bytes:
    padded = options + b"\x00" * ((-len(options)) % 4)
    header = struct.pack(
        ">HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        ((20 + len(padded)) // 4) << 4,
        flags,
        window,
        0,
        0,
    ) + padded
    return header + payload


def udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def packet(timestamp: float, payload: bytes, protocol: int = 6, **kwargs) -> tuple:
    return timestamp, 1, ipv4(payload, protocol, **kwargs)


def raw_packet(timestamp: float, ip_datagram: bytes) -> tuple:
    return timestamp, 1, ip_datagram


def classic_pcap(frames: list[bytes], *, linktype: int = 1) -> bytes:
    magic = b"\xd4\xc3\xb2\xa1"
    out = [magic + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype)]
    for index, frame in enumerate(frames):
        out.append(struct.pack("<IIII", 1, index * 1000, len(frame), len(frame)) + frame)
    return b"".join(out)


def ethernet(payload: bytes) -> bytes:
    return b"\x00" * 12 + b"\x08\x00" + payload


# DNS -----------------------------------------------------------------------


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def dns_query(ident: int, name: str, qtype: int = 1, *, flags: int = 0x0100) -> bytes:
    return struct.pack(">HHHHHH", ident, flags, 1, 0, 0, 0) + dns_name(name) + struct.pack(
        ">HH", qtype, 1
    )


def dns_response(
    ident: int,
    name: str,
    *,
    flags: int = 0x8180,
    ttl: int = 60,
    address: bytes = bytes([203, 0, 113, 5]),
    qtype: int = 1,
) -> bytes:
    header = struct.pack(">HHHHHH", ident, flags, 1, 1, 0, 0)
    question = dns_name(name) + struct.pack(">HH", qtype, 1)
    answer = dns_name(name) + struct.pack(">HHIH", qtype, 1, ttl, len(address)) + address
    return header + question + answer


# TLS -----------------------------------------------------------------------


def tls_record(content_type: int, version: int, payload: bytes) -> bytes:
    return bytes([content_type]) + struct.pack(">HH", version, len(payload)) + payload


def handshake(hs_type: int, body: bytes) -> bytes:
    return bytes([hs_type]) + len(body).to_bytes(3, "big") + body


def extension(kind: int, value: bytes) -> bytes:
    return struct.pack(">HH", kind, len(value)) + value


def client_hello(suites: list[int], sni: str | None = None) -> bytes:
    extensions = b""
    if sni is not None:
        name = sni.encode("ascii")
        extensions += extension(0, struct.pack(">H", len(name) + 3) + b"\x00" + struct.pack(">H", len(name)) + name)
    extensions += extension(43, b"\x02\x03\x04")
    body = (
        struct.pack(">H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack(">H", 2 * len(suites))
        + b"".join(struct.pack(">H", suite) for suite in suites)
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    return tls_record(22, 0x0301, handshake(1, body))


def server_hello(cipher: int) -> bytes:
    extensions = extension(43, b"\x02\x03\x04")
    body = (
        struct.pack(">H", 0x0303)
        + b"\x22" * 32
        + b"\x00"
        + struct.pack(">H", cipher)
        + b"\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    return tls_record(22, 0x0303, handshake(2, body))


def der(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    count = (len(content).bit_length() + 7) // 8
    return bytes([tag, 0x80 | count]) + len(content).to_bytes(count, "big") + content


def oid_value(arcs: tuple[int, ...]) -> bytes:
    first = bytes([40 * arcs[0] + arcs[1]])
    chunks = []
    for arc in arcs[2:]:
        values = [arc & 0x7F]
        arc >>= 7
        while arc:
            values.append(0x80 | (arc & 0x7F))
            arc >>= 7
        chunks.extend(reversed(values))
    return first + bytes(chunks)


def oid(arcs: tuple[int, ...]) -> bytes:
    return der(0x06, oid_value(arcs))


def certificate_der(*, truncated: bool = False) -> bytes:
    signature = der(0x30, oid((1, 2, 840, 113549, 1, 1, 11)) + der(0x05, b""))
    rsa = der(0x30, oid((1, 2, 840, 113549, 1, 1, 1)) + der(0x05, b""))
    version = der(0xA0, der(0x02, b"\x02"))
    serial = der(0x02, b"\x2a")
    issuer = der(0x30, der(0x31, oid((2, 5, 4, 3)) + der(0x0C, b"Example CA")))
    subject = der(0x30, der(0x31, oid((2, 5, 4, 3)) + der(0x0C, b"Example Host")))
    validity = der(0x30, der(0x17, b"240101000000Z") + der(0x17, b"250101000000Z"))
    spki = der(0x30, rsa + der(0x03, b"\x00" + b"\x01" * 8))
    extension = der(0x30, oid((2, 5, 29, 19)) + der(0x01, b"\xff") + der(0x04, b"\x30\x00"))
    extensions = der(0xA3, der(0x30, extension))
    tbs = der(0x30, version + serial + signature + issuer + validity + subject + spki + extensions)
    cert = der(0x30, tbs + signature + der(0x03, b"\x00" + b"\x99" * 8))
    return cert[:-7] if truncated else cert


def certificate_message(certs: list[bytes]) -> bytes:
    entries = b"".join(len(cert).to_bytes(3, "big") + cert for cert in certs)
    body = b"\x00" + len(entries).to_bytes(3, "big") + entries
    return tls_record(22, 0x0303, handshake(11, body))


class OfflineNetworkTests(unittest.TestCase):
    # G-0501 support: non-first fragments are available here.
    def test_iter_ip_packets_keeps_fragments_and_strips_padding(self):
        first = ipv4(b"A" * 8, 17, fragment=0x2000)
        second = ipv4(b"B" * 8, 17, fragment=1)
        capture = classic_pcap(
            [ethernet(first + b"\x00" * 6), ethernet(second + b"\x00" * 6)]
        )
        packets = list(iter_ip_packets(capture))
        self.assertEqual(len(packets), 2)
        self.assertEqual(packets[0][2][20:], b"A" * 8)
        self.assertEqual(packets[1][2][20:], b"B" * 8)

    # G-0504
    def test_retransmissions_are_counted_per_flow_and_direction(self):
        packets = [
            packet(1.0, tcp_segment(1000, 80, seq=100, flags=0x02, payload=b"SYN-data")),
            packet(1.1, tcp_segment(1000, 80, seq=100, payload=b"SYN-data")),
            packet(1.2, tcp_segment(1000, 80, seq=108, payload=b"next")),
        ]
        flows = tcp_retransmissions(packets)
        self.assertEqual(len(flows), 1)
        flow = next(iter(flows.values()))
        self.assertEqual(flow["packets"], 3)
        self.assertEqual(flow["retransmissions"], 1)
        self.assertAlmostEqual(flow["rate"], 1 / 3)

    # G-0505
    def test_handshake_timing_and_incomplete_handshake(self):
        packets = [
            packet(1.0, tcp_segment(1000, 80, seq=100, flags=0x02)),
            packet(1.05, tcp_segment(80, 1000, seq=500, ack=101, flags=0x12), source=DST, destination=SRC),
            packet(1.10, tcp_segment(1000, 80, seq=101, ack=501, flags=0x10)),
            packet(2.0, tcp_segment(2000, 443, seq=1, flags=0x02)),
        ]
        results = {item["flow"]: item for item in tcp_handshake_timing(packets)}
        complete = [item for item in results.values() if item["state"] == "complete"]
        self.assertEqual(len(complete), 1)
        self.assertAlmostEqual(complete[0]["synack_rtt_seconds"], 0.05)
        self.assertAlmostEqual(complete[0]["handshake_seconds"], 0.10)
        self.assertEqual(complete[0]["initiator"], "192.0.2.1:1000")
        self.assertTrue(any(item["state"] == "no_synack" for item in results.values()))

    # G-0506
    def test_reset_is_distinguished_from_orderly_fin_close(self):
        reset = [
            packet(1.0, tcp_segment(1000, 80, seq=1, flags=0x02)),
            packet(1.1, tcp_segment(80, 1000, seq=1, flags=0x04), source=DST, destination=SRC),
        ]
        orderly = [
            packet(1.0, tcp_segment(2000, 443, seq=1, flags=0x02)),
            packet(1.1, tcp_segment(443, 2000, seq=1, flags=0x11), source=DST, destination=SRC),
            packet(1.2, tcp_segment(2000, 443, seq=1, flags=0x11)),
        ]
        flows = tcp_closures(reset + orderly)
        reset_flow = next(flow for flow in flows.values() if flow["rst_count"])
        fin_flow = next(flow for flow in flows.values() if flow["fin_count"] == 2)
        self.assertEqual(reset_flow["close_type"], "reset")
        self.assertTrue(reset_flow["reset_observed"])
        self.assertEqual(fin_flow["close_type"], "fin")
        self.assertTrue(fin_flow["normal_close_observed"])
        self.assertEqual(fin_flow["rst_count"], 0)

    # G-0507
    def test_tcp_options_mss_window_scale_and_extensions(self):
        options = (
            b"\x02\x04\x05\xb4"
            + b"\x03\x03\x07"
            + b"\x04\x02"
            + b"\x01"
            + b"\x08\x0a"
            + b"\x00" * 8
        )
        packets = [
            packet(
                1.0,
                tcp_segment(1000, 80, seq=1, flags=0x02, window=65535, options=options),
            ),
            packet(
                1.1,
                tcp_segment(80, 1000, seq=1, flags=0x12, window=4096, options=b"\x02\x04\x05\x78"),
                source=DST,
                destination=SRC,
            ),
        ]
        flow = next(iter(tcp_options(packets).values()))
        self.assertEqual(flow["mss"], {"client": 1460, "server": 1400})
        self.assertEqual(flow["window_scale"], {"client": 7})
        self.assertTrue(flow["sack_permitted"]["client"])
        self.assertTrue(flow["timestamps"]["client"])
        self.assertEqual(flow["initial_window"]["client"], 65535)
        self.assertTrue(flow["negotiated"])
        self.assertIn("MSS", flow["option_names"])

    # G-0508
    def test_fragmentation_reports_gaps_and_missing_tail(self):
        fragments = [
            raw_packet(1.0, ipv4(b"A" * 8, 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"B" * 8, 17, fragment=1)),
            raw_packet(1.2, ipv4(b"C" * 8, 17, fragment=3)),
        ]
        report = ip_fragmentation(fragments)
        group = next(iter(report.values()))
        self.assertEqual(group["gaps"], [[16, 24]])
        self.assertEqual(group["missing_bytes"], 8)
        self.assertFalse(group["complete"])
        self.assertTrue(group["first_fragment_seen"])
        self.assertTrue(group["last_fragment_seen"])

    def test_fragmentation_without_final_fragment_is_incomplete(self):
        fragments = [
            raw_packet(1.0, ipv4(b"A" * 8, 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"B" * 8, 17, fragment=0x2001)),
        ]
        group = next(iter(ip_fragmentation(fragments).values()))
        self.assertFalse(group["last_fragment_seen"])
        self.assertEqual(group["gaps"], [])

    # G-0509
    def test_reassembly_only_when_all_fragments_are_present(self):
        complete = [
            raw_packet(1.0, ipv4(b"AAAAAAAA", 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"BBBBBBBB", 17, fragment=1)),
            raw_packet(1.2, ipv4(b"CCCCCCCC", 17, fragment=2)),
        ]
        results = reassemble_ip(complete)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["payload"], b"A" * 8 + b"B" * 8 + b"C" * 8)
        self.assertEqual(results[0]["length"], 24)
        self.assertEqual(len(results[0]["sha256"]), 64)

        incomplete = complete[:1]  # more-fragments set but no final fragment
        self.assertEqual(reassemble_ip(incomplete), [])

    def test_reassembly_rejects_conflicting_overlaps(self):
        fragments = [
            raw_packet(1.0, ipv4(b"AAAA", 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"BBBB", 17, fragment=1)),
            raw_packet(1.2, ipv4(b"CCCC", 17, fragment=2)),
            raw_packet(1.3, ipv4(b"ZZZZ", 17, fragment=2)),
        ]
        self.assertEqual(reassemble_ip(fragments), [])

    def test_ipv6_fragment_reassembly(self):
        def fragment(offset: int, more: int, payload: bytes) -> bytes:
            header = struct.pack(
                ">BBHI", 17, 0, ((offset // 8) << 3) | more, 0xABCD
            )
            return ipv6_pkt(header + payload, 44)

        packets = [
            raw_packet(1.0, fragment(0, 1, b"one12345")),
            raw_packet(1.1, fragment(8, 0, b"two12345")),
        ]
        results = reassemble_ip(packets)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["payload"], b"one12345two12345")
        self.assertEqual(results[0]["version"], 6)

    # G-0510
    def test_dns_queries_and_answers_from_udp(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(7, "example.test")), protocol=17),
            packet(
                1.1,
                udp_datagram(53, 53000, dns_response(7, "example.test", ttl=120)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
            packet(1.2, udp_datagram(9999, 12345, b"not dns"), protocol=17),
        ]
        messages = dns_messages(packets)
        self.assertEqual(len(messages), 2)
        query, response = messages
        self.assertTrue(query["query"])
        self.assertEqual(query["questions"][0]["name"], "example.test")
        self.assertFalse(response["query"])
        self.assertEqual(response["answers"][0]["address"], "203.0.113.5")
        self.assertEqual(response["answers"][0]["ttl"], 120)

    # G-0511
    def test_truncated_dns_and_tcp_fallback(self):
        truncated = dns_response(9, "example.test", flags=0x8200)
        fallback_query = dns_query(9, "example.test")
        tcp_dns = struct.pack(">H", len(fallback_query)) + fallback_query
        packets = [
            packet(1.0, udp_datagram(53, 53000, truncated), protocol=17, source=DST, destination=SRC),
            packet(1.2, tcp_segment(53000, 53, seq=10, payload=tcp_dns)),
        ]
        result = dns_truncation(packets)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0]["tcp_fallback"])
        self.assertEqual(result[0]["tcp_attempts"], 1)
        self.assertEqual(result[0]["id"], 9)

        without_fallback = dns_truncation(packets[:1])
        self.assertFalse(without_fallback[0]["tcp_fallback"])

    # G-0512
    def test_dns_ttl_comparison(self):
        packets = [
            packet(
                1.0,
                udp_datagram(53, 53000, dns_response(1, "example.test", ttl=60)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
            packet(
                2.0,
                udp_datagram(53, 53000, dns_response(2, "example.test", ttl=30)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        report = dns_response_ttls(packets)
        group = report["example.test/1"]
        self.assertEqual(group["samples"], 2)
        self.assertEqual(group["first_ttl"], 60)
        self.assertEqual(group["last_ttl"], 30)
        self.assertEqual(group["min_ttl"], 30)
        self.assertEqual(group["changes"], 1)

    # G-0513
    def test_unanswered_dns_queries(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(11, "missing.test")), protocol=17),
            packet(2.0, udp_datagram(53001, 53, dns_query(12, "answered.test")), protocol=17),
            packet(
                2.1,
                udp_datagram(53, 53001, dns_response(12, "answered.test")),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        unanswered = dns_unanswered(packets)
        self.assertEqual(len(unanswered), 1)
        self.assertEqual(unanswered[0]["name"], "missing.test")
        self.assertEqual(unanswered[0]["server"], "198.51.100.2")
        self.assertEqual(dns_unanswered(packets, window_seconds=0.2), unanswered)

    # G-0514 / G-0515 / G-0516
    def test_tls_hello_negotiation_and_extensions(self):
        packets = [
            packet(1.0, tcp_segment(1000, 443, seq=10, payload=client_hello([0x1301, 0x1302], "service.test"))),
            packet(1.1, tcp_segment(443, 1000, seq=20, payload=server_hello(0x1301)), source=DST, destination=SRC),
        ]
        hellos = tls_hellos(packets)
        self.assertEqual([item["message"] for item in hellos], ["ClientHello", "ServerHello"])
        self.assertEqual(hellos[0]["cipher_suites"], ["0x1301", "0x1302"])
        self.assertEqual(hellos[1]["selected_cipher_suite"], "0x1301")

        negotiation = next(iter(tls_negotiation(packets).values()))
        self.assertTrue(negotiation["complete"])
        self.assertEqual(negotiation["selected_version"], "0x0304")
        self.assertEqual(negotiation["selected_cipher_suite"], "0x1301")
        self.assertIn("0x1301", negotiation["offered_cipher_suites"])

        extensions = next(iter(tls_extensions(packets).values()))
        self.assertIn(43, extensions["types"])
        self.assertIn(0, extensions["types"])
        self.assertEqual(extensions["observed_server_name"], "service.test")
        self.assertNotIn("user", extensions)

    # G-0517
    def test_certificate_structure_is_validated(self):
        good = certificate_der()
        message = certificate_message([good, good])
        packets = [packet(1.0, tcp_segment(443, 1000, seq=20, payload=message), source=DST, destination=SRC)]
        results = tls_certificates(packets)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["count"], 2)
        cert = results[0]["certificates"][0]
        self.assertTrue(cert["structural_valid"])
        self.assertEqual(cert["version"], "v3")
        self.assertEqual(cert["serial_number"], "0x2a")
        self.assertEqual(cert["signature_algorithm"], "1.2.840.113549.1.1.11")
        self.assertEqual(cert["public_key_algorithm"], "1.2.840.113549.1.1.1")
        self.assertEqual(cert["not_before"], "2024-01-01T00:00:00Z")
        self.assertEqual(cert["extension_count"], 1)
        self.assertNotIn("subject", cert)

        bad_message = certificate_message([certificate_der(truncated=True)])
        bad_packets = [packet(1.0, tcp_segment(443, 1000, seq=20, payload=bad_message), source=DST, destination=SRC)]
        bad_cert = tls_certificates(bad_packets)[0]["certificates"][0]
        self.assertFalse(bad_cert["structural_valid"])
        self.assertTrue(bad_cert["issues"])

    # Limits, validation and the offline guarantee.
    def test_invalid_inputs_are_rejected(self):
        with self.assertRaises(ValidationError):
            list(tcp_retransmissions("not an iterable"))
        with self.assertRaises(ValidationError):
            list(iter_ip_packets(b"\x00\x00\x00\x00"))
        with self.assertRaises(ValidationError):
            dns_messages([], ports=[])
        with self.assertRaises(ValidationError):
            dns_truncation([], window_seconds=-1)
        with self.assertRaises(ValidationError):
            dns_unanswered([], window_seconds=float("nan"))
        with self.assertRaises(ValidationError):
            list(ip_fragmentation([(1.0, 1)]))

    def test_large_fragment_groups_are_bounded(self):
        with self.assertRaises(ValidationError):
            ip_fragmentation(
                [
                    raw_packet(index, ipv4(b"x", 17, fragment=0x2000))
                    for index in range(8193)
                ]
            )
        self.assertGreater(MAX_REASSEMBLED_BYTES, 0)

    def test_no_socket_is_created(self):
        calls = [
            lambda: list(iter_ip_packets(classic_pcap([]))),
            lambda: tcp_retransmissions([]),
            lambda: tcp_handshake_timing([]),
            lambda: tcp_closures([]),
            lambda: tcp_options([]),
            lambda: ip_fragmentation([]),
            lambda: reassemble_ip([]),
            lambda: dns_messages([]),
            lambda: dns_truncation([]),
            lambda: dns_response_ttls([]),
            lambda: dns_unanswered([]),
            lambda: correlate_dns([]),
            lambda: tls_hellos([]),
            lambda: tls_negotiation([]),
            lambda: tls_extensions([]),
            lambda: tls_certificates([]),
        ]
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network")):
            for call in calls:
                call()


class DnsCorrelationTests(unittest.TestCase):
    """correlate_dns: pair queries and responses by id + question."""

    def test_matches_query_and_response(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(7, "example.test")), protocol=17),
            packet(
                1.1,
                udp_datagram(53, 53000, dns_response(7, "example.test", ttl=120)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        result = correlate_dns(packets)
        self.assertEqual(
            result["counts"],
            {
                "messages": 2,
                "queries": 1,
                "responses": 1,
                "matched": 1,
                "unanswered": 0,
                "orphans": 0,
                "duplicates": 0,
                "truncated": 0,
                "malformed": 0,
            },
        )
        self.assertEqual(result["keys"], {"matched": ["7:example.test/1"], "unanswered": [], "orphans": []})
        matched = result["matched"][0]
        self.assertEqual((matched["query_timestamp"], matched["response_timestamp"]), (1.0, 1.1))
        self.assertEqual((matched["response_rcode"], matched["answer_count"]), (0, 1))
        self.assertEqual(result["problems"], [])

    def test_unanswered_queries_and_orphan_responses(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(8, "missing.test")), protocol=17),
            packet(
                2.0,
                udp_datagram(53, 53000, dns_response(9, "late.test")),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        result = correlate_dns(packets)
        self.assertEqual(result["keys"]["unanswered"], ["8:missing.test/1"])
        self.assertEqual(result["keys"]["orphans"], ["9:late.test/1"])
        self.assertEqual(result["counts"]["matched"], 0)
        self.assertEqual(result["unanswered"][0]["destination"], "198.51.100.2")
        self.assertEqual(result["orphans"][0]["source"], "198.51.100.2")

    def test_question_name_and_type_must_match(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(10, "example.test", 1)), protocol=17),
            packet(
                1.1,
                udp_datagram(53, 53000, dns_response(10, "example.test", qtype=28)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        result = correlate_dns(packets)
        self.assertEqual(result["counts"]["matched"], 0)
        self.assertEqual(result["keys"]["unanswered"], ["10:example.test/1"])
        self.assertEqual(result["keys"]["orphans"], ["10:example.test/28"])

    def test_stable_key_dedup_keeps_the_first_observation(self):
        query = udp_datagram(53000, 53, dns_query(11, "example.test"))
        response = udp_datagram(53, 53000, dns_response(11, "example.test"))
        packets = [
            packet(1.0, query, protocol=17),
            packet(1.1, query, protocol=17),
            packet(1.2, response, protocol=17, source=DST, destination=SRC),
            packet(1.3, response, protocol=17, source=DST, destination=SRC),
        ]
        result = correlate_dns(packets)
        self.assertEqual(result["counts"]["queries"], 1)
        self.assertEqual(result["counts"]["responses"], 1)
        self.assertEqual(result["counts"]["duplicates"], 2)
        self.assertEqual(result["matched"][0]["query_timestamp"], 1.0)
        self.assertEqual(result["matched"][0]["response_timestamp"], 1.2)

    def test_truncated_messages_are_skipped(self):
        packets = [
            packet(1.0, udp_datagram(53000, 53, dns_query(12, "example.test")), protocol=17),
            packet(
                1.1,
                udp_datagram(53, 53000, dns_response(12, "example.test", flags=0x8200)),
                protocol=17,
                source=DST,
                destination=SRC,
            ),
        ]
        result = correlate_dns(packets)
        self.assertEqual(result["counts"]["truncated"], 1)
        self.assertEqual(result["counts"]["matched"], 0)
        self.assertEqual(result["counts"]["unanswered"], 1)
        self.assertTrue(any("truncated" in problem for problem in result["problems"]))

    def test_malformed_payloads_never_raise(self):
        malformed = [
            packet(1.0, udp_datagram(53000, 53, b"\x00" * 5), protocol=17),
            packet(
                1.1,
                udp_datagram(
                    53000, 53, struct.pack(">HHHHHH", 1, 0x0100, 999, 0, 0, 0)
                ),
                protocol=17,
            ),
            packet(1.2, udp_datagram(53000, 53, dns_query(13, "")), protocol=17),
        ]
        result = correlate_dns(malformed)
        self.assertEqual(result["counts"]["queries"], 1)  # root name is valid DNS
        self.assertEqual(result["counts"]["matched"], 0)
        self.assertEqual(result, correlate_dns(malformed))

    def test_empty_capture_is_empty(self):
        result = correlate_dns([])
        self.assertEqual(result["counts"]["messages"], 0)
        self.assertEqual(
            result["keys"], {"matched": [], "unanswered": [], "orphans": []}
        )


if __name__ == "__main__":
    unittest.main()
