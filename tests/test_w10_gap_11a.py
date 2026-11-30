"""Regression tests for gap closure in W3-11A (G-0501..G-0517).

Only ``tests.test_w3_11a``, ``tests.test_pcap_offline`` and this module are run
for this change. All inputs are synthetic bytes built in memory.
"""

from __future__ import annotations

import inspect
import struct
import unittest

from garbage_intel import network_packets as np
from garbage_intel.pcap_offline import iter_packets
from tests.test_w3_11a import (
    DST,
    SRC,
    certificate_der,
    certificate_message,
    classic_pcap,
    dns_query,
    dns_response,
    ethernet,
    ipv4,
    packet,
    raw_packet,
    tcp_segment,
    udp_datagram,
)


class TestGapClosures(unittest.TestCase):
    """One regression per corrected ID (plus the downstream DNS IDs)."""

    def test_g0505_synack_must_acknowledge_syn(self):
        good = [
            packet(1.0, tcp_segment(1000, 80, seq=100, flags=0x02)),
            packet(
                1.05,
                tcp_segment(80, 1000, seq=500, ack=101, flags=0x12),
                source=DST,
                destination=SRC,
            ),
            packet(1.10, tcp_segment(1000, 80, seq=101, ack=501, flags=0x10)),
        ]
        state = {item["state"] for item in np.tcp_handshake_timing(good)}
        self.assertEqual(state, {"complete"})

        wrong_ack = [
            good[0],
            packet(
                1.05,
                tcp_segment(80, 1000, seq=500, ack=999, flags=0x12),
                source=DST,
                destination=SRC,
            ),
            good[2],
        ]
        state = {item["state"] for item in np.tcp_handshake_timing(wrong_ack)}
        self.assertEqual(state, {"no_synack"})

        # A SYN carrying data is acknowledged past its payload as well.
        syn_data = [
            packet(1.0, tcp_segment(1000, 80, seq=100, flags=0x02, payload=b"ABCDEFGH")),
            packet(
                1.05,
                tcp_segment(80, 1000, seq=500, ack=109, flags=0x12),
                source=DST,
                destination=SRC,
            ),
        ]
        self.assertEqual(
            [item["state"] for item in np.tcp_handshake_timing(syn_data)], ["no_ack"]
        )

    def test_g0508_overlaps_are_reported_from_raw_ranges(self):
        fragments = [
            raw_packet(1.0, ipv4(b"AAAA", 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"BBBB", 17, fragment=1)),
            raw_packet(1.2, ipv4(b"CCCC", 17, fragment=2)),
            raw_packet(1.3, ipv4(b"ZZZZ", 17, fragment=2)),
        ]
        group = next(iter(np.ip_fragmentation(fragments).values()))
        self.assertEqual(group["overlaps"], [[16, 20]])
        self.assertEqual(group["gaps"], [[4, 8], [12, 16]])
        self.assertEqual(group["missing_bytes"], 8)

        gapped = [
            raw_packet(1.0, ipv4(b"AAAA", 17, fragment=0x2000)),
            raw_packet(1.1, ipv4(b"BBBB", 17, fragment=0x2002)),
            raw_packet(1.2, ipv4(b"CCCC", 17, fragment=3)),
        ]
        report = next(iter(np.ip_fragmentation(gapped).values()))
        self.assertEqual(report["overlaps"], [])
        self.assertEqual(report["gaps"], [[4, 16], [20, 24]])

    def test_g0510_tcp_dns_survives_single_pass_capture_iterator(self):
        query = dns_query(21, "example.test")
        prefixed = struct.pack(">H", len(query)) + query
        capture = classic_pcap(
            [
                ethernet(ipv4(udp_datagram(53000, 53, query), 17)),
                ethernet(ipv4(tcp_segment(53000, 53, seq=10, payload=prefixed), 6)),
            ]
        )
        messages = np.dns_messages(iter_packets(capture))
        self.assertEqual([item["transport"] for item in messages], ["udp", "tcp"])
        self.assertEqual([item["id"] for item in messages], [21, 21])

    def test_g0511_tcp_fallback_is_seen_from_generator(self):
        truncated = dns_response(9, "example.test", flags=0x8200)
        fallback = struct.pack(">H", len(dns_query(9, "example.test"))) + dns_query(
            9, "example.test"
        )
        packets = (
            item
            for item in [
                packet(
                    1.0,
                    udp_datagram(53, 53000, truncated),
                    protocol=17,
                    source=DST,
                    destination=SRC,
                ),
                packet(1.2, tcp_segment(53000, 53, seq=10, payload=fallback)),
            ]
        )
        result = np.dns_truncation(packets)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0]["tcp_fallback"])
        self.assertEqual(result[0]["tcp_attempts"], 1)
        self.assertAlmostEqual(result[0]["tcp_first_seen"], 1.2)

    def test_g0512_tcp_dns_ttls_from_generator(self):
        response = dns_response(5, "example.test", ttl=42)
        tcp_dns = struct.pack(">H", len(response)) + response
        packets = (
            item
            for item in [
                packet(
                    1.0,
                    tcp_segment(53, 53000, seq=20, payload=tcp_dns),
                    source=DST,
                    destination=SRC,
                )
            ]
        )
        report = np.dns_response_ttls(packets)
        group = report["example.test/1"]
        self.assertEqual(group["first_ttl"], 42)
        self.assertEqual(group["samples"], 1)
        self.assertEqual(group["observations"][0]["server"], "198.51.100.2")

    def test_g0513_unanswered_tcp_query_from_generator(self):
        query = dns_query(31, "missing.test")
        tcp_dns = struct.pack(">H", len(query)) + query
        packets = (
            item for item in [packet(1.0, tcp_segment(53000, 53, seq=10, payload=tcp_dns))]
        )
        unanswered = np.dns_unanswered(packets)
        self.assertEqual(len(unanswered), 1)
        self.assertEqual(unanswered[0]["name"], "missing.test")
        self.assertEqual(unanswered[0]["transport"], "tcp")

    def test_offline_and_non_objective_guarantees_are_kept(self):
        source = inspect.getsource(np)
        for token in (
            "import socket",
            "socket.socket",
            "import urllib",
            "import requests",
            "import subprocess",
            "os.system",
            "import scapy",
            "open(",
        ):
            self.assertNotIn(token, source)

        cert = certificate_der()
        message = certificate_message([cert])
        packets = [
            packet(
                1.0,
                tcp_segment(443, 1000, seq=20, payload=message),
                source=DST,
                destination=SRC,
            )
        ]
        report = np.tls_certificates(packets)[0]["certificates"][0]
        for key in ("subject", "issuer", "common_name", "identity", "user"):
            self.assertNotIn(key, report)
        self.assertIn("subject_fingerprint_sha256", report)
        self.assertIn("issuer_fingerprint_sha256", report)
        # G-0501..G-0503 remain served by pcap_offline, not duplicated here.
        self.assertNotIn("def validate_pcap", source)
        self.assertNotIn("def udp_sessions", source)


if __name__ == "__main__":
    unittest.main()
