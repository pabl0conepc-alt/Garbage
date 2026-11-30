"""Regression tests for the G-0518..G-0534 gaps closed in W10 (wave-3)."""

from __future__ import annotations

import struct
import unittest

from garbage_intel.net_protocol_forensics import (
    arp_analysis,
    dhcp_transactions,
    http2_metadata,
)

try:  # unittest discover puts ``tests/`` on sys.path
    from test_w3_11b import (
        CLIENT_MAC,
        HTTP2_PREFACE,
        OTHER_MAC,
        SRC,
        arp_frame,
        classic_pcap,
        dhcp,
        dhcp_option,
        hpack_literal,
        http2_frame,
        tcp,
        udp,
    )
except ImportError:  # ``python -m unittest tests.test_w10_gap_11b``
    from tests.test_w3_11b import (
        CLIENT_MAC,
        HTTP2_PREFACE,
        OTHER_MAC,
        SRC,
        arp_frame,
        classic_pcap,
        dhcp,
        dhcp_option,
        hpack_literal,
        http2_frame,
        tcp,
        udp,
    )


class TestHPACKBounds(unittest.TestCase):
    def test_invalid_dynamic_index_is_counted_not_raised(self):
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, b"\xff\x00")
        result = http2_metadata([tcp(stream, dport=80)])[0]
        self.assertEqual(result["headers"], [])
        self.assertEqual(result["undecodable_blocks"], 1)

    def test_invalid_dynamic_name_index_in_literal_is_counted(self):
        block = bytes([0x40 | 62]) + b"\x01x\x01y"
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, block)
        result = http2_metadata([tcp(stream, dport=80)])[0]
        self.assertEqual(result["headers"], [])
        self.assertEqual(result["undecodable_blocks"], 1)

    def test_indexed_dynamic_header_never_leaks_a_credential(self):
        block = hpack_literal(
            "authorization", "Bearer topsecret", incremental=True
        ) + bytes([0x80 | 62])
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, block)
        result = http2_metadata([tcp(stream, dport=80)])
        self.assertEqual(
            [item["value"] for item in result[0]["headers"]],
            ["<redacted>", "<redacted>"],
        )
        self.assertNotIn("topsecret", repr(result))


class TestDHCPTransactionCap(unittest.TestCase):
    def test_cap_does_not_create_an_empty_transaction(self):
        packets = [
            udp(
                dhcp(1, (index + 1).to_bytes(4, "big"), dhcp_option(53, b"\x01")),
                sport=68,
                dport=67,
                timestamp=100.0 + index,
            )
            for index in range(10001)
        ]
        transactions = dhcp_transactions(packets)
        self.assertEqual(len(transactions), 10000)
        self.assertTrue(all(item["messages"] for item in transactions))


class TestARPFrames(unittest.TestCase):
    def test_null_linktype_accepts_both_family_byte_orders(self):
        arp = arp_frame(1, CLIENT_MAC, SRC, bytes(6), bytes(4))[14:]
        for family in (struct.pack("<I", 6), struct.pack(">I", 6)):
            with self.subTest(family=family.hex()):
                report = arp_analysis(
                    classic_pcap([(100.0, family + arp)], linktype=0)
                )
                self.assertEqual(len(report["frames"]), 1)
                self.assertEqual(report["frames"][0]["sender_ip"], "192.0.2.1")

    def test_vlan_tagged_ethernet_frame_is_parsed(self):
        arp = arp_frame(1, CLIENT_MAC, SRC, bytes(6), bytes(4))[14:]
        frame = bytes(12) + b"\x81\x00\x00\x01\x08\x06" + arp
        report = arp_analysis(classic_pcap([(100.0, frame)], linktype=1))
        self.assertEqual(len(report["frames"]), 1)
        self.assertEqual(report["frames"][0]["sender_ip"], "192.0.2.1")

    def test_probe_is_gratuitous_without_being_a_conflict(self):
        probe = arp_frame(
            1, CLIENT_MAC, bytes(4), bytes.fromhex("ffffffffffff"), SRC
        )
        report = arp_analysis(classic_pcap([(100.0, probe)]))
        self.assertEqual(len(report["gratuitous"]), 1)
        self.assertTrue(report["gratuitous"][0]["gratuitous"])
        self.assertEqual(report["conflicts"], [])

    def test_gratuitous_request_announcements_conflict(self):
        broadcast = bytes.fromhex("ffffffffffff")
        frames = [
            (100.0, arp_frame(1, CLIENT_MAC, SRC, broadcast, SRC)),
            (101.0, arp_frame(1, OTHER_MAC, SRC, broadcast, SRC)),
        ]
        report = arp_analysis(classic_pcap(frames))
        self.assertEqual(len(report["conflicts"]), 1)
        self.assertEqual(
            report["conflicts"][0]["macs"],
            ["00:11:22:33:44:55", "66:77:88:99:aa:bb"],
        )


if __name__ == "__main__":
    unittest.main()
