"""Small deterministic PCAP/PCAPNG fixtures for parser tests."""

from __future__ import annotations

import struct


def _ipv4(
    payload: bytes,
    protocol: int,
    source: bytes,
    target: bytes,
    flags_offset: int = 0x4000,
) -> bytes:
    total = 20 + len(payload)
    return (
        b"\x45\x00"
        + struct.pack(">H", total)
        + b"\x00\x01"
        + struct.pack(">H", flags_offset)
        + b"\x40"
        + bytes([protocol])
        + b"\x00\x00"
        + source
        + target
        + payload
    )


def _ipv6_fragment(
    payload: bytes,
    next_header: int,
    source: bytes,
    target: bytes,
    fragment: int,
) -> bytes:
    """IPv6 datagram with a Fragment header (``fragment`` is offset<<3 | more)."""
    header = struct.pack(
        ">IHBB16s16s",
        0x60000000,
        8 + len(payload),
        44,
        64,
        source,
        target,
    )
    return header + struct.pack(">BBHI", next_header, 0, fragment, 1) + payload


def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return (
        b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb"
        + struct.pack(">H", ethertype)
        + payload
    )


def _udp(source: int, target: int, payload: bytes) -> bytes:
    return struct.pack(">HHHH", source, target, 8 + len(payload), 0) + payload


def _tcp(source: int, target: int, payload: bytes) -> bytes:
    return (
        struct.pack(">HHIIHHHH", source, target, 1, 1, 0x5018, 4096, 0, 0)
        + payload
    )


def _dns_query(name: str) -> bytes:
    question = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    ) + b"\x00\x00\x01\x00\x01"
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question


def _client_hello(host: str) -> bytes:
    host_bytes = host.encode("ascii")
    server_name = b"\x00" + struct.pack(">H", len(host_bytes)) + host_bytes
    server_name_list = struct.pack(">H", len(server_name)) + server_name
    extension = b"\x00\x00" + struct.pack(">H", len(server_name_list)) + server_name_list
    extensions = struct.pack(">H", len(extension)) + extension
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + b"\x00\x02\x00\x2f"
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def packets() -> list[bytes]:
    dns = _ethernet(
        _ipv4(
            _udp(53000, 53, _dns_query("example.com")),
            17,
            b"\xc0\x00\x02\x0a",
            b"\xcb\x00\x71\x35",
        )
    )
    http = _ethernet(
        _ipv4(
            _tcp(50000, 80, b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
            6,
            b"\xc0\x00\x02\x0a",
            b"\xcb\x00\x71\x36",
        )
    )
    tls = _ethernet(
        _ipv4(
            _tcp(50001, 443, _client_hello("tls.example")),
            6,
            b"\xc0\x00\x02\x0a",
            b"\xcb\x00\x71\x37",
        )
    )
    return [dns, http, tls]


def classic_pcap_from(frames: list[bytes]) -> bytes:
    global_header = (
        b"\xd4\xc3\xb2\xa1"
        + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    )
    records = []
    for index, packet in enumerate(frames):
        records.append(
            struct.pack("<IIII", 1700000000 + index, 123456 + index, len(packet), len(packet))
            + packet
        )
    return global_header + b"".join(records)


def classic_pcap() -> bytes:
    return classic_pcap_from(packets())


def fragmented_pcap() -> bytes:
    """Two fragmented datagrams: the first fragment carries the L4 header."""
    source6 = bytes.fromhex("20010db8000000000000000000000001")
    target6 = bytes.fromhex("20010db8000000000000000000000002")
    return classic_pcap_from(
        [
            _ethernet(
                _ipv4(
                    _udp(53000, 53, _dns_query("frag.example")[:8]),
                    17,
                    b"\xc0\x00\x02\x0a",
                    b"\xcb\x00\x71\x35",
                    flags_offset=0x2000,
                )
            ),
            _ethernet(
                _ipv4(
                    b"\x00" * 16,
                    17,
                    b"\xc0\x00\x02\x0a",
                    b"\xcb\x00\x71\x35",
                    flags_offset=0x0001,
                )
            ),
            _ethernet(
                _ipv6_fragment(
                    _udp(53001, 53, b"") + b"\x00" * 8,
                    17,
                    source6,
                    target6,
                    0x0001,
                ),
                ethertype=0x86DD,
            ),
            _ethernet(
                _ipv6_fragment(b"\x00" * 16, 17, source6, target6, 0x0008),
                ethertype=0x86DD,
            ),
        ]
    )


def _block(block_type: int, body: bytes) -> bytes:
    total = 12 + len(body)
    padding = (-len(body)) % 4
    return (
        struct.pack("<II", block_type, total + padding)
        + body
        + b"\x00" * padding
        + struct.pack("<I", total + padding)
    )


def pcapng() -> bytes:
    section = (
        b"\x4d\x3c\x2b\x1a"
        + struct.pack("<HH", 1, 0)
        + b"\xff" * 8
    )
    interface = struct.pack("<HHI", 1, 0, 65535)
    packet = packets()[0]
    timestamp = 1700000000 * 1_000_000 + 123456
    enhanced = (
        struct.pack(
            "<IIIII",
            0,
            timestamp >> 32,
            timestamp & 0xFFFFFFFF,
            len(packet),
            len(packet),
        )
        + packet
    )
    return (
        _block(0x0A0D0D0A, section)
        + _block(1, interface)
        + _block(6, enhanced)
    )
