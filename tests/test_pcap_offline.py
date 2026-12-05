"""Offline tests for the pcap/pcapng reader using synthetic capture bytes."""

from __future__ import annotations

import socket
import struct
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.pcap_offline import (
    explain_capture,
    iter_packets,
    tcp_flow_summary,
    udp_sessions,
    validate_pcap,
)

SHB = 0x0A0D0D0A
IDB = 0x00000001
EPB = 0x00000006
SRC = bytes([192, 0, 2, 1])
DST = bytes([198, 51, 100, 2])
SRC6 = bytes.fromhex("20010db8000000000000000000000001")
DST6 = bytes.fromhex("20010db8000000000000000000000002")


def tcp_segment(sport: int, dport: int, flags: int = 0, payload: bytes = b"") -> bytes:
    return struct.pack(
        ">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 8192, 0, 0
    ) + payload


def udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def ip_packet(
    protocol: int,
    payload: bytes,
    source: bytes = SRC,
    destination: bytes = DST,
    *,
    version: int = 4,
    fragment: int = 0,
    next_header: int | None = None,
) -> bytes:
    if version == 4:
        header = struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(payload),
            1,
            fragment,
            64,
            protocol,
            0,
            source,
            destination,
        )
    else:
        header = struct.pack(
            ">IHBB16s16s",
            0x60000000,
            len(payload),
            next_header or protocol,
            64,
            source,
            destination,
        )
    return header + payload


def ethernet(frame_payload: bytes, ethertype: int = 0x0800, padding: bytes = b"") -> bytes:
    return b"\x00" * 12 + struct.pack(">H", ethertype) + frame_payload + padding


def classic_pcap(
    packets: list[tuple[int, int, bytes]],
    *,
    endian: str = "<",
    nanoseconds: bool = False,
    linktype: int = 1,
    snaplen: int = 65535,
) -> bytes:
    magic = (
        b"\xd4\xc3\xb2\xa1"
        if not nanoseconds and endian == "<"
        else b"\xa1\xb2\xc3\xd4"
        if not nanoseconds
        else b"\x4d\x3c\xb2\xa1"
        if endian == "<"
        else b"\xa1\xb2\x3c\x4d"
    )
    out = [magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, snaplen, linktype)]
    for seconds, fraction, frame in packets:
        out.append(
            struct.pack(endian + "IIII", seconds, fraction, len(frame), len(frame))
            + frame
        )
    return b"".join(out)


def pcapng_block(endian: str, block_type: int, body: bytes) -> bytes:
    total = len(body) + 12
    return (
        struct.pack(endian + "II", block_type, total)
        + body
        + struct.pack(endian + "I", total)
    )


def shb(
    endian: str = "<",
    *,
    major: int = 1,
    minor: int = 0,
    section_length: int = -1,
    options: bytes = b"",
) -> bytes:
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    return pcapng_block(
        endian,
        SHB,
        bom
        + struct.pack(endian + "HHq", major, minor, section_length)
        + options,
    )


def idb(
    endian: str = "<",
    *,
    linktype: int = 1,
    snaplen: int = 65535,
    options: bytes = b"",
) -> bytes:
    return pcapng_block(
        endian, IDB, struct.pack(endian + "HHI", linktype, 0, snaplen) + options
    )


def epb(
    endian: str = "<",
    *,
    interface: int = 0,
    ticks: int = 0,
    frame: bytes = b"",
    captured: int | None = None,
    original: int | None = None,
    declared: int | None = None,
) -> bytes:
    captured = len(frame) if captured is None else captured
    original = len(frame) if original is None else original
    body = struct.pack(
        endian + "IIIII",
        interface,
        ticks >> 32,
        ticks & 0xFFFFFFFF,
        captured,
        original,
    ) + frame + b"\x00" * ((-len(frame)) % 4)
    if declared is None:
        return pcapng_block(endian, EPB, body)
    total = declared
    return struct.pack(endian + "II", EPB, total) + body + struct.pack(
        endian + "I", total
    )


def tsresol_option(exponent: int, base10: bool = True, endian: str = "<") -> bytes:
    value = exponent if base10 else exponent | 0x80
    return struct.pack(endian + "HH", 9, 1) + bytes([value]) + b"\x00\x00\x00"


class ValidatePcapTests(unittest.TestCase):
    def test_validates_classic_little_endian_capture(self):
        capture = classic_pcap([(1, 500000, ethernet(ip_packet(6, tcp_segment(1, 2))))])
        report = validate_pcap(capture)

        self.assertEqual(report["format"], "pcap")
        self.assertEqual(report["endianness"], "<")
        self.assertEqual(report["version"], [2, 4])
        self.assertEqual(report["linktypes"], [1])
        self.assertEqual(report["packets"], 1)
        self.assertEqual(report["bytes"], len(capture))

    def test_validates_big_endian_and_nanosecond_capture(self):
        capture = classic_pcap(
            [(2, 123456789, ethernet(ip_packet(17, udp_datagram(1, 2))))],
            endian=">",
            nanoseconds=True,
        )
        report = validate_pcap(capture)

        self.assertEqual(report["endianness"], ">")
        self.assertTrue(report["nanoseconds"])

    def test_empty_capture_is_valid(self):
        self.assertEqual(validate_pcap(classic_pcap([]))["packets"], 0)

    def test_rejects_bad_magic_version_snaplen_and_linktype(self):
        capture = classic_pcap([])
        for mutated, message in (
            (b"\x00\x00\x00\x00" + capture[4:], "neither pcap nor pcapng"),
            (capture[:4] + struct.pack("<H", 3) + capture[6:], "unsupported pcap version"),
            (capture[:16] + struct.pack("<I", 0) + capture[20:], "invalid pcap snaplen"),
            (capture[:20] + struct.pack("<I", 999) + capture[24:], "unsupported pcap LinkType"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    validate_pcap(mutated)

    def test_rejects_truncated_header_and_record(self):
        capture = classic_pcap([(1, 0, ethernet(ip_packet(6, tcp_segment(1, 2))))])
        with self.assertRaisesRegex(ValidationError, "truncated pcap global header"):
            validate_pcap(capture[:20])
        with self.assertRaisesRegex(ValidationError, "truncated pcap packet header"):
            validate_pcap(capture[:30])
        with self.assertRaisesRegex(ValidationError, "truncated pcap packet data"):
            validate_pcap(capture[:-4])

    def test_rejects_inconsistent_record_lengths(self):
        body = ethernet(ip_packet(6, tcp_segment(1, 2)))
        header = classic_pcap([])[:4] + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
        with self.assertRaisesRegex(ValidationError, "captured length exceeds"):
            validate_pcap(header + struct.pack("<IIII", 1, 0, len(body), 1) + body)
        with self.assertRaisesRegex(ValidationError, "invalid captured length"):
            validate_pcap(header + struct.pack("<IIII", 1, 0, 70000, 70000) + b"\x00" * 8)
        with self.assertRaisesRegex(ValidationError, "invalid pcap timestamp fraction"):
            validate_pcap(header + struct.pack("<IIII", 1, 1000000, 4, 4) + b"\x00" * 4)
        with self.assertRaisesRegex(ValidationError, "truncated pcap packet data"):
            validate_pcap(header + struct.pack("<IIII", 1, 0, 4, 4))

    def test_rejects_trailing_bytes_after_last_record(self):
        capture = classic_pcap([(1, 0, b"\x00" * 4)]) + b"\xde\xad"
        with self.assertRaisesRegex(ValidationError, "truncated pcap packet header"):
            validate_pcap(capture)

    def test_validates_pcapng_shb_idb_epb(self):
        frame = ethernet(ip_packet(6, tcp_segment(1, 2)))
        capture = shb() + idb() + epb(ticks=1_700_000_000_000_000, frame=frame)
        report = validate_pcap(capture)

        self.assertEqual(report["format"], "pcapng")
        self.assertEqual(report["endianness"], "<")
        self.assertEqual(report["version"], [1, 0])
        self.assertEqual(report["sections"], 1)
        self.assertEqual(report["interfaces"][0]["linktype"], 1)
        self.assertEqual(report["linktypes"], [1])
        self.assertEqual(report["packets"], 1)

    def test_validates_pcapng_big_endian_and_multiple_interfaces(self):
        capture = (
            shb(">")
            + idb(">", linktype=1)
            + idb(">", linktype=101, options=tsresol_option(9, endian=">"))
            + epb(">", ticks=1_700_000_000_000_000_000, frame=b"\x45")
            + epb(
                ">",
                interface=1,
                ticks=1_700_000_000_000_000_000,
                frame=ip_packet(17, udp_datagram(1, 2)),
            )
        )
        report = validate_pcap(capture)

        self.assertEqual(report["endianness"], ">")
        self.assertEqual(report["linktypes"], [1, 101])
        self.assertEqual(report["packets"], 2)
        self.assertEqual(report["interfaces"][1]["timestamp_resolution"], 1e9)

    def test_validates_multiple_sections(self):
        capture = shb() + idb() + epb(frame=b"\x45") + shb() + idb(linktype=101)
        report = validate_pcap(capture)

        self.assertEqual(report["sections"], 2)
        self.assertEqual(report["packets"], 1)
        self.assertEqual(report["interfaces"], [
            {"id": 0, "linktype": 1, "snaplen": 65535, "timestamp_resolution": 1e6},
            {"id": 0, "linktype": 101, "snaplen": 65535, "timestamp_resolution": 1e6},
        ])

    def test_pcapng_sections_may_change_byte_order(self):
        first = (
            shb("<")
            + idb("<")
            + epb("<", ticks=1_000_000, frame=ethernet(ip_packet(17, udp_datagram(1, 2))))
        )
        second = (
            shb(">")
            + idb(">", linktype=101)
            + epb(">", interface=0, ticks=2_000_000, frame=ip_packet(17, udp_datagram(1, 2)))
        )
        capture = first + second

        report = validate_pcap(capture)
        self.assertEqual(report["sections"], 2)
        self.assertEqual(report["packets"], 2)
        self.assertEqual(report["endianness"], "<")

        packets = list(iter_packets(capture))
        self.assertEqual([item[0] for item in packets], [1.0, 2.0])
        self.assertEqual([item[1] for item in packets], [1, 101])

    def test_rejects_invalid_pcapng_shb(self):
        with self.assertRaisesRegex(ValidationError, "neither pcap nor pcapng"):
            validate_pcap(b"\x01\x02\x03\x04" + b"\x00" * 40)
        with self.assertRaisesRegex(ValidationError, "truncated Section Header Block"):
            validate_pcap(shb()[:20])
        with self.assertRaisesRegex(ValidationError, "invalid pcapng byte-order magic"):
            validate_pcap(shb()[:8] + b"\x00\x00\x00\x00" + shb()[12:])
        with self.assertRaisesRegex(ValidationError, "unsupported pcapng version"):
            validate_pcap(shb(major=2))
        with self.assertRaisesRegex(ValidationError, "invalid pcapng section length"):
            validate_pcap(shb(section_length=1000000))

    def test_rejects_inconsistent_pcapng_block_lengths(self):
        with self.assertRaisesRegex(ValidationError, "block length mismatch"):
            validate_pcap(shb()[:-4] + struct.pack("<I", 24))
        with self.assertRaisesRegex(ValidationError, "invalid pcapng block length"):
            validate_pcap(shb()[:4] + struct.pack("<I", 9) + shb()[8:])
        with self.assertRaisesRegex(ValidationError, "short Interface Description Block"):
            validate_pcap(shb() + pcapng_block("<", IDB, b"\x01\x00\x00\x00"))
        with self.assertRaisesRegex(ValidationError, "short Enhanced Packet Block"):
            validate_pcap(shb() + idb() + pcapng_block("<", EPB, b"\x00" * 12))

    def test_rejects_bad_idb_and_epb_fields(self):
        frame = ethernet(ip_packet(6, tcp_segment(1, 2)))
        with self.assertRaisesRegex(ValidationError, "unsupported pcapng LinkType"):
            validate_pcap(shb() + idb(linktype=999))
        with self.assertRaisesRegex(ValidationError, "invalid pcapng snaplen"):
            validate_pcap(shb() + idb(snaplen=300000))
        with self.assertRaisesRegex(ValidationError, "unsupported if_tsresol"):
            validate_pcap(shb() + idb(options=tsresol_option(20)))
        with self.assertRaisesRegex(ValidationError, "undefined interface"):
            validate_pcap(shb() + idb() + epb(interface=1, frame=frame))
        with self.assertRaisesRegex(ValidationError, "Enhanced Packet Block length mismatch"):
            validate_pcap(shb() + idb() + epb(frame=frame, captured=len(frame) - 4))
        with self.assertRaisesRegex(ValidationError, "captured length exceeds"):
            validate_pcap(shb() + idb() + epb(frame=b"\x00" * 4, original=2))
        with self.assertRaisesRegex(ValidationError, "invalid captured length"):
            validate_pcap(shb() + idb(snaplen=20) + epb(frame=b"\x00" * 24))
        with self.assertRaisesRegex(ValidationError, "truncated pcapng block header"):
            validate_pcap(shb() + b"\x00" * 8)


class IterPacketsTests(unittest.TestCase):
    def test_yields_ip_packet_without_ethernet_padding(self):
        ip = ip_packet(6, tcp_segment(1234, 80, 0x02, b"payload"))
        capture = classic_pcap([(10, 250000, ethernet(ip, padding=b"\x00" * 16))])
        packets = list(iter_packets(capture))

        self.assertEqual(len(packets), 1)
        timestamp, linktype, payload = packets[0]
        self.assertAlmostEqual(timestamp, 10.25)
        self.assertEqual(linktype, 1)
        self.assertEqual(payload, ip)

    def test_skips_non_ip_frames_and_non_first_fragments(self):
        ip = ip_packet(17, udp_datagram(53, 5000))
        capture = classic_pcap(
            [
                (1, 0, ethernet(ip, ethertype=0x0806, padding=b"\x00" * 18)),
                (2, 0, ethernet(ip)),
                (3, 0, ethernet(ip_packet(17, udp_datagram(1, 2), fragment=8))),
            ]
        )
        packets = list(iter_packets(capture))

        self.assertEqual([item[0] for item in packets], [2.0])
        self.assertEqual(packets[0][2], ip)

    def test_pcapng_uses_interface_timestamp_resolution(self):
        capture = (
            shb()
            + idb(options=tsresol_option(9))
            + epb(ticks=1_500_000_000_000_000_000, frame=ethernet(ip_packet(17, udp_datagram(1, 2))))
        )
        packets = list(iter_packets(capture))

        self.assertEqual(len(packets), 1)
        self.assertAlmostEqual(packets[0][0], 1_500_000_000.0)

    def test_raw_linktype_and_ipv6_frames(self):
        frame = ip_packet(17, udp_datagram(1, 2), SRC6, DST6, version=6)
        capture = classic_pcap([(1, 0, frame)], linktype=101)
        packets = list(iter_packets(capture))

        self.assertEqual(packets[0][2], frame)

    def test_validates_before_yielding(self):
        with self.assertRaisesRegex(ValidationError, "neither pcap nor pcapng"):
            list(iter_packets(b"\x00\x00\x00\x00" + b"\x00" * 40))


class TcpFlowSummaryTests(unittest.TestCase):
    def packets(self) -> list[tuple]:
        capture = classic_pcap(
            [
                (1, 0, ethernet(ip_packet(6, tcp_segment(50000, 80, 0x02)))),
                (
                    1,
                    100000,
                    ethernet(ip_packet(6, tcp_segment(80, 50000, 0x12), DST, SRC)),
                ),
                (
                    1,
                    200000,
                    ethernet(ip_packet(6, tcp_segment(50000, 80, 0x10, b"0123456789"))),
                ),
                (
                    1,
                    300000,
                    ethernet(ip_packet(6, tcp_segment(80, 50000, 0x11), DST, SRC)),
                ),
                (1, 400000, ethernet(ip_packet(6, tcp_segment(50000, 80, 0x04)))),
                (1, 500000, ethernet(ip_packet(17, udp_datagram(50000, 53)))),
            ]
        )
        return list(iter_packets(capture))

    def test_groups_both_directions_and_counts_flags_and_bytes(self):
        summary = tcp_flow_summary(self.packets())
        key = "192.0.2.1:50000 <-> 198.51.100.2:80"

        self.assertEqual(list(summary), [key])
        flow = summary[key]
        self.assertEqual(flow["endpoint_a"], "192.0.2.1:50000")
        self.assertEqual(flow["endpoint_b"], "198.51.100.2:80")
        self.assertEqual(flow["packets"], 5)
        self.assertEqual(flow["bytes"], 10)
        self.assertEqual(flow["total_bytes"], 210)
        self.assertEqual(flow["syn"], 2)
        self.assertEqual(flow["fin"], 1)
        self.assertEqual(flow["rst"], 1)
        self.assertAlmostEqual(flow["first_seen"], 1.0)
        self.assertAlmostEqual(flow["last_seen"], 1.4)

    def test_skips_malformed_transport_headers(self):
        packets = [
            (1.0, 1, ip_packet(6, b"\x00" * 10)),
            (2.0, 1, ip_packet(6, tcp_segment(1, 2)[:12] + b"\x00" * 8)),
            (3.0, 1, ip_packet(6, tcp_segment(1, 2), fragment=16)),
        ]
        self.assertEqual(tcp_flow_summary(packets), {})

    def test_rejects_invalid_input(self):
        with self.assertRaisesRegex(ValidationError, "iterable of tuples"):
            tcp_flow_summary(b"not packets")
        with self.assertRaisesRegex(ValidationError, "must be \\(timestamp, linktype, payload\\)"):
            tcp_flow_summary([(1.0, 1)])
        with self.assertRaisesRegex(ValidationError, "invalid timestamp"):
            tcp_flow_summary([(float("nan"), 1, b"")])


class UdpSessionsTests(unittest.TestCase):
    def packets(self) -> list[tuple]:
        return [
            (float(second), 1, ip_packet(17, udp_datagram(5000, 53, b"query")))
            if second in (0, 5, 20)
            else (
                float(second),
                1,
                ip_packet(17, udp_datagram(53, 5000, b"answer"), DST, SRC),
            )
            for second in (0, 1, 5, 6, 20)
        ]

    def test_splits_by_inactivity_window_and_merges_directions(self):
        sessions = udp_sessions(self.packets(), 2)

        self.assertEqual(len(sessions), 3)
        self.assertEqual(
            [session["start"] for session in sessions], [0.0, 5.0, 20.0]
        )
        self.assertEqual(
            [session["end"] for session in sessions], [1.0, 6.0, 20.0]
        )
        self.assertEqual([session["packets"] for session in sessions], [2, 2, 1])
        self.assertEqual([session["bytes"] for session in sessions], [11, 11, 5])
        key = "192.0.2.1:5000 <-> 198.51.100.2:53"
        self.assertTrue(all(session["flow"] == key for session in sessions))
        self.assertAlmostEqual(sessions[0]["duration"], 1.0)

    def test_sorts_out_of_order_packets_before_splitting(self):
        packets = [
            (6.0, 1, ip_packet(17, udp_datagram(1, 2))),
            (0.0, 1, ip_packet(17, udp_datagram(1, 2))),
            (1.0, 1, ip_packet(17, udp_datagram(1, 2))),
        ]
        sessions = udp_sessions(packets, 1)
        self.assertEqual([session["packets"] for session in sessions], [2, 1])

    def test_rejects_invalid_window(self):
        for value, message in (
            (0, "between 0 and"),
            (-1, "between 0 and"),
            (float("inf"), "between 0 and"),
            ("2", "positive number"),
            (True, "positive number"),
        ):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, message):
                    udp_sessions([], value)

    def test_skips_malformed_datagrams(self):
        packets = [
            (1.0, 1, ip_packet(17, b"\x00" * 4)),
            (2.0, 1, ip_packet(17, struct.pack(">HHHH", 1, 2, 4, 0))),
            (3.0, 1, ip_packet(6, tcp_segment(1, 2))),
        ]
        self.assertEqual(udp_sessions(packets, 5), [])


class OfflineOnlyTests(unittest.TestCase):
    def test_no_socket_is_created(self):
        capture = (
            shb()
            + idb()
            + epb(frame=ethernet(ip_packet(6, tcp_segment(1, 2))))
            + epb(frame=ethernet(ip_packet(17, udp_datagram(1, 2))))
        )
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network")):
            report = validate_pcap(capture)
            packets = list(iter_packets(capture))
            tcp_flow_summary(packets)
            udp_sessions(packets, 5)

        self.assertEqual(report["packets"], 2)
        self.assertEqual(len(packets), 2)


class ExplainCaptureTests(unittest.TestCase):
    def test_explains_classic_capture(self):
        capture = classic_pcap([
            (1, 0, ethernet(ip_packet(6, tcp_segment(50000, 80, payload=b"GET /")))),
            (2, 0, ethernet(ip_packet(6, tcp_segment(80, 50000, flags=0x12), source=DST, destination=SRC))),
            (3, 0, ethernet(ip_packet(17, udp_datagram(53000, 53, b"dns")))),
        ])
        result = explain_capture(capture)
        self.assertEqual(result["facts"]["format"], "pcap")
        self.assertEqual(result["facts"]["frames"], 3)
        self.assertEqual(result["facts"]["ip_packets"], 3)
        self.assertEqual(result["facts"]["transport"], {"tcp": 2, "udp": 1, "other": 0})
        self.assertEqual(result["facts"]["first_timestamp"], 1.0)
        self.assertEqual(result["facts"]["last_timestamp"], 3.0)
        self.assertEqual(result["facts"]["duration_seconds"], 2.0)
        self.assertEqual(result["top_tcp_flows"][0]["packets"], 2)
        self.assertIn("tcp_present", result["reason_codes"])
        self.assertIn("udp_present", result["reason_codes"])
        self.assertEqual(result, explain_capture(capture))

    def test_explains_empty_capture(self):
        result = explain_capture(classic_pcap([]))
        self.assertEqual(result["facts"]["frames"], 0)
        self.assertIsNone(result["facts"]["first_timestamp"])
        self.assertIn("empty_capture", result["reason_codes"])
        self.assertEqual(result["top_tcp_flows"], [])

    def test_explains_pcapng_and_limits_flows(self):
        capture = shb() + idb() + epb(frame=ethernet(ip_packet(6, tcp_segment(50000, 80))))
        result = explain_capture(capture, max_flows=1)
        self.assertEqual(result["facts"]["format"], "pcapng")
        self.assertEqual(len(result["top_tcp_flows"]), 1)
        with self.assertRaises(ValidationError):
            explain_capture(classic_pcap([]), max_flows=0)

    def test_rejects_invalid_capture(self):
        with self.assertRaises(ValidationError):
            explain_capture(b"not a capture")


if __name__ == "__main__":
    unittest.main()
