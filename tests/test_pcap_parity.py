"""The C and Python PCAP triage engines must report the same facts.

``pcap_triage.scan_capture`` prefers the optional C engine and falls back to
Python. Both read the same validated capture, so every case here compares the
complete report (names in order, flows, counts, timestamps), not a sorted or
partial view. The cases are the frames where the engines used to disagree:
Ethernet padding, IP fragments, truncated datagrams, long or binary names,
VLAN 0x9100, several pcapng sections and interfaces, and binary timestamp
resolutions.
"""

from __future__ import annotations

import random
import struct
import unittest

from garbage_intel import native
from garbage_intel.errors import ValidationError
from garbage_intel.modules import pcap_triage

try:
    from pcap_fixtures import _client_hello, _dns_query, _ipv4, _tcp, _udp, classic_pcap, pcapng
except ModuleNotFoundError:  # ``python -m unittest tests.test_pcap_parity``
    from tests.pcap_fixtures import _client_hello, _dns_query, _ipv4, _tcp, _udp, classic_pcap, pcapng

SRC = b"\xc0\x00\x02\x0a"
DST = b"\xcb\x00\x71\x35"
COMPARED = (
    "format", "link_type", "packet_count", "captured_bytes", "protocols", "names",
    "first_timestamp", "last_timestamp", "truncated", "names_truncated", "flows",
    "flows_truncated",
)


def ether(payload: bytes, ethertype: int = 0x0800, vlan: int | None = None, pad: bool = True) -> bytes:
    tag = struct.pack(">HH", vlan, 7) if vlan is not None else b""
    frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + tag + struct.pack(">H", ethertype) + payload
    # Real NICs pad short Ethernet frames to 60 bytes (without FCS).
    return frame + b"\x00" * (60 - len(frame)) if pad and len(frame) < 60 else frame


def ipv6(payload: bytes, next_header: int) -> bytes:
    return (
        b"\x60\x00\x00\x00" + struct.pack(">HBB", len(payload), next_header, 64)
        + b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x01"
        + b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x02"
        + payload
    )


def classic(frames: list[bytes], linktype: int = 1, *, original: list[int] | None = None,
            nanoseconds: bool = False) -> bytes:
    magic = b"\x4d\x3c\xb2\xa1" if nanoseconds else b"\xd4\xc3\xb2\xa1"
    out = [magic + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, linktype)]
    for index, frame in enumerate(frames):
        size = original[index] if original else len(frame)
        fraction = (250_000 + index) * (1000 if nanoseconds else 1)
        out.append(struct.pack("<IIII", 1_700_000_000 + index, fraction, len(frame), size) + frame)
    return b"".join(out)


def _block(block_type: int, body: bytes) -> bytes:
    padding = (-len(body)) % 4
    total = 12 + len(body) + padding
    return struct.pack("<II", block_type, total) + body + b"\x00" * padding + struct.pack("<I", total)


def _section() -> bytes:
    return _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HH", 1, 0) + b"\xff" * 8)


def _interface(linktype: int, tsresol: int | None = None) -> bytes:
    body = struct.pack("<HHI", linktype, 0, 65535)
    if tsresol is not None:
        body += struct.pack("<HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3 + b"\x00" * 4
    return _block(1, body)


def _packet(interface: int, ticks: int, frame: bytes) -> bytes:
    return _block(6, struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame)


def run_both(data: bytes) -> tuple[dict, dict]:
    with_c = pcap_triage.scan_capture(data)
    saved = native._C_PCAP
    native._C_PCAP = False
    try:
        python = pcap_triage.scan_capture(data)
    finally:
        native._C_PCAP = saved
    return with_c, python


@unittest.skipUnless(native._C is not None and native._C_PCAP and native._C_PCAP_FLOWS,
                     "C PCAP engine not built")
class PcapEngineParityTests(unittest.TestCase):
    def assertSameReport(self, data: bytes, label: str) -> dict:
        with_c, python = run_both(data)
        self.assertEqual(with_c["engine"], "c-native", label)
        self.assertEqual(python["engine"], "python-fallback", label)
        for key in COMPARED:
            self.assertEqual(with_c[key], python[key], f"{label}: {key}")
        return with_c

    def test_fixtures(self):
        self.assertSameReport(classic_pcap(), "classic fixture")
        self.assertSameReport(pcapng(), "pcapng fixture")

    def test_padded_short_frame_counts_the_datagram_not_the_padding(self):
        report = self.assertSameReport(classic([ether(_ipv4(_udp(1000, 2000, b""), 17, SRC, DST))]), "padding")
        self.assertEqual(report["flows"][0]["bytes"], 28)

    def test_non_first_fragment_is_skipped(self):
        packet = bytearray(_ipv4(_udp(1000, 53, _dns_query("frag.example")), 17, SRC, DST))
        packet[6:8] = b"\x00\x10"  # fragment offset 16 (x8 bytes)
        report = self.assertSameReport(classic([ether(bytes(packet))]), "fragment")
        self.assertEqual(report["protocols"]["ipv4"], 0)

    def test_datagram_longer_than_the_capture_is_skipped(self):
        frame = ether(_ipv4(_tcp(50000, 80, b"GET / HTTP/1.1\r\nHost: cut.example\r\n\r\n"), 6, SRC, DST), pad=False)
        report = self.assertSameReport(classic([frame[:50]], original=[len(frame)]), "snaplen cut")
        self.assertEqual(report["protocols"]["ipv4"], 0)

    def test_ipv6_payload_length_is_honoured(self):
        frame = ether(ipv6(_udp(5353, 53, _dns_query("six.example")), 17), 0x86DD) + b"\x00" * 6
        report = self.assertSameReport(classic([frame]), "ipv6 trailer")
        self.assertEqual(report["names"], [{"kind": "dns", "value": "six.example", "qtype": 1}])

    def test_long_and_binary_names(self):
        long_name = ".".join(["a" * 63] * 4)  # 255 characters
        frames = [
            ether(_ipv4(_udp(1000, 53, _dns_query(long_name)), 17, SRC, DST)),
            ether(_ipv4(_udp(1000, 53, _dns_query("x" * 63 + "." + "y" * 63 + "." + "z" * 63)), 17, SRC, DST)),
            ether(_ipv4(_tcp(50001, 443, _client_hello("tls.example").replace(b"tls.example", b"tls.ex\x80ple")), 6, SRC, DST)),
            ether(_ipv4(_tcp(50002, 443, _client_hello("ctl.example").replace(b"ctl.example", b"ctl\x01example")), 6, SRC, DST)),
            ether(_ipv4(_tcp(50003, 80, b"GET / HTTP/1.1\r\nHost:\t Mixed.Example \r\n\r\n"), 6, SRC, DST)),
            ether(_ipv4(_tcp(50004, 8080, b"GET / HTTP/1.1\nhost: lf.example\nAccept: */*\n\n"), 6, SRC, DST)),
        ]
        report = self.assertSameReport(classic(frames), "names")
        values = [item["value"] for item in report["names"]]
        self.assertNotIn(long_name, values)
        self.assertIn("mixed.example ", values)
        self.assertIn("lf.example", values)

    def test_name_order_does_not_depend_on_the_engine(self):
        report = self.assertSameReport(classic_pcap(), "order")
        self.assertEqual([item["kind"] for item in report["names"]], ["dns", "http_host", "tls_sni"])

    def test_vlan_qinq_and_loopback(self):
        dns = _ipv4(_udp(1000, 53, _dns_query("vlan.example")), 17, SRC, DST)
        self.assertSameReport(classic([ether(dns, 0x0800, vlan=0x9100)]), "vlan 0x9100")
        six = ipv6(_udp(1000, 53, _dns_query("loop.example")), 17)
        self.assertSameReport(classic([struct.pack("<I", 2) + six], linktype=0), "loopback family mismatch")

    def test_first_timestamp_includes_non_ip_frames(self):
        arp = ether(b"\x00\x01\x08\x00\x06\x04\x00\x01" + b"\x00" * 20, 0x0806)
        dns = ether(_ipv4(_udp(1000, 53, _dns_query("late.example")), 17, SRC, DST))
        report = self.assertSameReport(classic([arp, dns]), "arp first")
        self.assertTrue(report["first_timestamp"].startswith("2023-11-14T22:13:20.25"))

    def test_nanosecond_classic_capture(self):
        self.assertSameReport(classic([ether(_ipv4(_udp(1, 53, _dns_query("ns.example")), 17, SRC, DST))], nanoseconds=True), "ns")

    def test_pcapng_sections_interfaces_and_resolutions(self):
        dns = _ipv4(_udp(1000, 53, _dns_query("raw.example")), 17, SRC, DST)
        cases = {
            "two interfaces": _section() + _interface(101) + _interface(1) + _packet(1, 1_700_000_000_000_000, ether(dns)) + _packet(0, 1_700_000_001_000_000, dns),
            "two sections": _section() + _interface(1) + _packet(0, 1_700_000_000_000_000, ether(dns))
            + _section() + _interface(101) + _packet(0, 1_700_000_002_000_000, dns),
            "base-2 resolution": _section() + _interface(101, 0x80 | 20) + _packet(0, 1_700_000_000 << 20, dns),
            "nanoseconds": _section() + _interface(101, 9) + _packet(0, 1_700_000_000_123_456_000, dns),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assertSameReport(data, label)

    def test_random_mutations_agree_or_fail_validation(self):
        seed = random.Random(20261203)
        frames = [
            ether(_ipv4(_udp(1000, 53, _dns_query("mut.example")), 17, SRC, DST)),
            ether(_ipv4(_tcp(50001, 443, _client_hello("mut.example")), 6, SRC, DST)),
            ether(_ipv4(_tcp(50000, 80, b"GET / HTTP/1.1\r\nHost: mut.example\r\n\r\n"), 6, SRC, DST)),
            ether(ipv6(_udp(5353, 53, _dns_query("six.example")), 17), 0x86DD),
        ]
        base = classic(frames)
        header = 24 + 16  # keep the global and first record headers intact
        checked = 0
        for _ in range(1500):
            data = bytearray(base)
            for _ in range(seed.randint(1, 6)):
                data[seed.randrange(header, len(data))] = seed.randrange(256)
            try:
                with_c, python = run_both(bytes(data))
            except ValidationError:
                continue
            checked += 1
            for key in COMPARED:
                self.assertEqual(with_c[key], python[key], f"mutation {checked}: {key}")
        self.assertGreater(checked, 500)


if __name__ == "__main__":
    unittest.main()
