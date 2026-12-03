"""Testes offline da revisão de capturas G-0535 a G-0550.

Nenhum teste abre socket, baixa captura ou usa dependência externa: todas as
entradas são geradas localmente em memória.
"""

from __future__ import annotations

import hashlib
import inspect
import io
import struct
import unittest
from pathlib import Path

from garbage_intel import capture_review as cr
from garbage_intel.errors import ValidationError
from garbage_intel.pcap_offline import iter_packets, tcp_flow_summary, validate_pcap

SRC = bytes([192, 0, 2, 1])
DST = bytes([192, 0, 2, 2])
SRC6 = bytes.fromhex("20010db8000000000000000000000001")


def ipv4(protocol: int, payload: bytes, source: bytes = SRC, destination: bytes = DST) -> bytes:
    return (
        struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0,
            source, destination,
        )
        + payload
    )


def ipv6(protocol: int, payload: bytes, destination: bytes = SRC6) -> bytes:
    return (
        struct.pack(">IHBB16s16s", 0x60000000, len(payload), protocol, 64, SRC6, destination)
        + payload
    )


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 8192, 0, 0) + payload


def classic(packets: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray(b"\xd4\xc3\xb2\xa1")
    out.extend(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 101))
    for seconds, fraction, frame in packets:
        out.extend(struct.pack("<IIII", seconds, fraction, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


# --- Leitor mínimo do rodapé Parquet (Thrift compact) usado nos testes. ---


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


def _thrift_value(data: bytes, offset: int, kind: int):
    if kind in (4, 5, 6):
        number, offset = _varint(data, offset)
        return (number >> 1) ^ -(number & 1), offset
    if kind == 8:
        length, offset = _varint(data, offset)
        return data[offset : offset + length], offset + length
    if kind == 3:
        return data[offset], offset + 1
    if kind in (1, 2):
        return kind == 1, offset
    if kind == 12:
        return _thrift_struct(data, offset)
    if kind == 9:
        header = data[offset]
        offset += 1
        size, element = header >> 4, header & 0x0F
        if size == 15:
            size, offset = _varint(data, offset)
        items = []
        for _ in range(size):
            item, offset = _thrift_value(data, offset, element)
            items.append(item)
        return items, offset
    raise AssertionError(f"tipo thrift inesperado: {kind}")


def _thrift_struct(data: bytes, offset: int) -> tuple[dict, int]:
    fields: dict[int, object] = {}
    fid = 0
    while True:
        header = data[offset]
        offset += 1
        if header == 0:
            return fields, offset
        delta, kind = header >> 4, header & 0x0F
        if delta:
            fid += delta
        else:
            number, offset = _varint(data, offset)
            fid = (number >> 1) ^ -(number & 1)
        fields[fid], offset = _thrift_value(data, offset, kind)


class OfflineAndSamplesTests(unittest.TestCase):
    """G-0550: amostras pequenas, sanitizadas e geradas localmente."""

    def test_module_has_no_network_or_process_imports(self):
        source = Path(inspect.getfile(cr)).read_text(encoding="utf-8")
        for forbidden in ("import socket", "import requests", "import subprocess",
                          "from urllib.request", "import http.client", "scapy"):
            self.assertNotIn(forbidden, source)

    def test_all_samples_are_valid_and_deterministic(self):
        for name in ("icmp", "multicast", "tls", "mixed"):
            capture = cr.build_sanitized_capture(name)
            self.assertEqual(capture, cr.build_sanitized_capture(name))
            report = validate_pcap(capture)
            self.assertEqual(report["format"], "pcap")
            self.assertGreaterEqual(report["packets"], 2)
            self.assertTrue(all(b in capture for b in (SRC, DST)))
            self.assertEqual(len(list(iter_packets(capture))), report["packets"])

    def test_unknown_sample_is_rejected(self):
        with self.assertRaises(ValidationError):
            cr.build_sanitized_capture("unknown")


class IcmpTests(unittest.TestCase):
    """G-0535: ICMP/ICMPv6 por tipo, código e direção."""

    def test_classic_icmp_directions(self):
        report = cr.icmp_summary(cr.build_sanitized_capture("icmp"))
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["messages"]["icmpv4/8/0"]["direction"], "request")
        self.assertEqual(report["messages"]["icmpv4/0/0"]["direction"], "reply")
        self.assertEqual(report["messages"]["icmpv4/3/3"]["direction"], "error")

    def test_icmpv6_neighbor_solicitation(self):
        ns = bytes([135, 0, 0, 0]) + b"\x00" * 4 + SRC6 + b"\x00" * 16
        packets = [(1.0, 101, ipv6(58, ns))]
        report = cr.icmp_summary(packets)
        self.assertEqual(report["messages"]["icmpv6/135/0"]["name"], "neighbor-solicitation")
        self.assertEqual(report["messages"]["icmpv6/135/0"]["direction"], "request")

    def test_non_icmp_packets_are_ignored(self):
        packets = [(1.0, 101, ipv4(6, tcp(1, 2, 0x02)))]
        self.assertEqual(cr.icmp_summary(packets)["total"], 0)


class MulticastTests(unittest.TestCase):
    """G-0536: IGMP e MLD."""

    def test_igmp_and_mld_groups(self):
        report = cr.multicast_summary(cr.build_sanitized_capture("multicast"))
        self.assertEqual(report["igmp"]["packets"], 1)
        self.assertEqual(report["igmp"]["groups"], {"239.1.2.3": 1})
        self.assertEqual(report["mld"]["by_type"], {"131": 1})
        self.assertEqual(report["mld"]["groups"], {"ff02::1": 1})

    def test_igmp_general_query(self):
        query = struct.pack(">BBH4s", 0x11, 0, 0, b"\x00\x00\x00\x00")
        report = cr.multicast_summary([(1.0, 101, ipv4(2, query))])
        self.assertEqual(report["igmp"]["groups"], {"0.0.0.0": 1})
        self.assertEqual(report["igmp"]["by_type"], {"0x11": 1})


class TlsTests(unittest.TestCase):
    """G-0537: renegociação TLS e limitações."""

    def test_renegotiation_indicator(self):
        report = cr.tls_renegotiation(cr.build_sanitized_capture("tls"))
        self.assertEqual(report["renegotiation_flows"], 1)
        flow = report["flows"][0]
        self.assertEqual(flow["client_hellos"], 2)
        self.assertEqual(flow["application_data_records"], 1)
        self.assertTrue(flow["renegotiation_observed"])
        self.assertTrue(any("TLS 1.3" in note for note in report["limitations"]))

    def test_single_handshake_is_not_renegotiation(self):
        hello = b"\x16\x03\x03\x00\x06\x01\x00\x00\x02\x03\x03"
        packets = [
            (1.0, 101, ipv4(6, tcp(40000, 443, 0x18, hello))),
            (2.0, 101, ipv4(6, tcp(443, 40000, 0x18, b"\x17\x03\x03\x00\x01x"))),
        ]
        report = cr.tls_renegotiation(packets)
        self.assertEqual(report["renegotiation_flows"], 0)
        self.assertEqual(report["flows"][0]["server_hellos"], 0)


class ZeekTests(unittest.TestCase):
    """G-0538: importação de logs Zeek."""

    CONN = (
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "service\tduration\torig_bytes\tresp_bytes\tconn_state\n"
        "1.5\tCx\t192.168.10.5\t50000\t10.0.0.9\t443\ttcp\ttls\t0.2\t100\t200\tSF\n"
    )

    def test_conn_log_normalization(self):
        report = cr.import_zeek_logs(self.CONN)
        self.assertEqual(report["log_type"], "conn")
        self.assertEqual(report["records"][0]["source"], "192.168.10.5")
        self.assertEqual(report["records"][0]["destination_port"], 443)
        self.assertEqual(report["records"][0]["ts"], 1.5)
        self.assertEqual(report["skipped"], 0)

    def test_dns_type_detection_and_record_limit(self):
        log = (
            "#fields\tts\tuid\tquery\tqtype_name\trcode_name\tanswers\n"
            "2.0\tQ1\texample.test\tA\tNOERROR\t192.0.2.9\n"
            "3.0\tQ2\tother.test\tA\tNXDOMAIN\t-\n"
        )
        report = cr.import_zeek_logs(log, max_records=1)
        self.assertEqual(report["log_type"], "dns")
        self.assertEqual(len(report["records"]), 1)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["records"][0]["query"], "example.test")

    def test_invalid_arguments(self):
        with self.assertRaises(ValidationError):
            cr.import_zeek_logs(self.CONN, log_type="bogus")
        with self.assertRaises(ValidationError):
            cr.import_zeek_logs(self.CONN, max_records=0)

    def test_local_path_input(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "conn.log"
            # Bytes: write_text would translate newlines on Windows and the
            # provenance hash is taken over the file as stored.
            path.write_bytes(self.CONN.encode("utf-8"))
            report = cr.import_zeek_logs(path)
            self.assertEqual(report["source"], str(path))
            self.assertEqual(len(report["records"]), 1)
            hashes = cr.provenance_hashes(
                cr.build_sanitized_capture("icmp"), {"conn.log": path}
            )
            self.assertEqual(
                hashes["derived"][0]["sha256"],
                hashlib.sha256(self.CONN.encode("utf-8")).hexdigest(),
            )


class EveTests(unittest.TestCase):
    """G-0539 e G-0540: EVE JSON e correlação por flow_id."""

    LINES = [
        '{"timestamp":"2026-01-01T00:00:00Z","flow_id":7,"event_type":"flow",'
        '"src_ip":"10.0.0.1","dest_ip":"10.0.0.2"}',
        '{"timestamp":"2026-01-01T00:00:01Z","flow_id":7,"event_type":"alert",'
        '"alert":{"signature_id":201,"signature":"regra","severity":2}}',
        '{"timestamp":"2026-01-01T00:00:02Z","flow_id":8,"event_type":"alert",'
        '"alert":{"signature_id":201,"signature":"regra","severity":2}}',
        "linha-invalida",
    ]

    def test_alerts_grouped_by_signature(self):
        report = cr.import_eve_json("\n".join(self.LINES))
        self.assertEqual(report["records"], 3)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["event_types"], {"alert": 2, "flow": 1})
        group = report["alerts_by_signature"]["201"]
        self.assertEqual(group["count"], 2)
        self.assertEqual(group["flow_ids"], [7, 8])

    def test_correlation_preserves_individual_events(self):
        report = cr.import_eve_json("\n".join(self.LINES))
        flows = cr.correlate_eve(report)["flows"]
        self.assertEqual(len(flows), 2)
        self.assertEqual(flows[0]["flow_id"], "7")
        self.assertEqual(flows[0]["event_count"], 2)
        self.assertEqual(flows[0]["event_types"], {"alert": 1, "flow": 1})
        self.assertEqual(flows[0]["signature_ids"], ["201"])
        self.assertEqual(flows[0]["events"][0]["event_type"], "flow")

    def test_unassociated_events_are_kept(self):
        result = cr.correlate_eve([{"event_type": "stats"}])
        self.assertIsNone(result["flows"][0]["flow_id"])
        self.assertEqual(result["total_events"], 1)


class CompareTests(unittest.TestCase):
    """G-0541: fluxos presentes em apenas uma captura."""

    def test_only_a_only_b_and_common(self):
        first = classic([
            (1, 0, ipv4(6, tcp(1000, 80, 0x02))),
            (1, 1, ipv4(17, struct.pack(">HHHH", 1000, 53, 8, 0))),
        ])
        second = classic([
            (1, 0, ipv4(6, tcp(1000, 80, 0x02))),
            (1, 1, ipv4(6, tcp(2000, 443, 0x02))),
        ])
        report = cr.compare_captures(first, second)
        self.assertEqual(report["counts"], {
            "capture_a": 2, "capture_b": 2, "only_a": 1, "only_b": 1, "common": 1,
        })
        self.assertIn("1000 <->", report["common"][0]["flow"])


class GapAndTimestampTests(unittest.TestCase):
    """G-0542 e G-0543: lacunas e consistência de timestamps."""

    PACKETS = [
        (1.0, 101, ipv4(1, b"\x08\x00\x00\x00\x00\x01\x00\x01")),
        (1.5, 101, ipv4(1, b"\x08\x00\x00\x00\x00\x01\x00\x02")),
        (9.5, 101, ipv4(1, b"\x08\x00\x00\x00\x00\x01\x00\x03")),
    ]

    def test_gaps_by_interface(self):
        packets = [item + ("iface-a",) for item in self.PACKETS]
        report = cr.capture_gaps(packets, max_gap_seconds=1.0)
        self.assertEqual(report["total_gaps"], 1)
        gap = report["interfaces"][0]["gaps"][0]
        self.assertEqual((gap["start"], gap["end"], gap["seconds"]), (1.5, 9.5, 8.0))

    def test_gaps_reject_invalid_threshold(self):
        with self.assertRaises(ValidationError):
            cr.capture_gaps(self.PACKETS, max_gap_seconds=0)

    def test_timestamp_alerts(self):
        packets = [item + ("iface-a",) for item in self.PACKETS]
        report = cr.timestamp_report(packets, max_jump_seconds=1.0)
        entry = report["interfaces"][0]
        self.assertEqual(entry["forward_jumps"], 1)
        self.assertEqual(entry["implausible"], 3)
        self.assertTrue(any("fora do intervalo plausível" in text for text in report["alerts"]))

    def test_out_of_order_is_detected(self):
        packets = [
            (946_684_801.0, 101, ipv4(1, b"\x00" * 4), "eth0"),
            (946_684_800.0, 101, ipv4(1, b"\x00" * 4), "eth0"),
        ]
        report = cr.timestamp_report(packets)
        self.assertEqual(report["interfaces"][0]["out_of_order"], 2)
        self.assertEqual(report["interfaces"][0]["implausible"], 0)


class FilterAndQueryTests(unittest.TestCase):
    """G-0544 e G-0545: filtros salvos e consultas tipadas."""

    CAPTURE = classic([
        (5, 0, ipv4(6, tcp(40000, 443, 0x02))),
        (5, 1, ipv4(6, tcp(443, 40000, 0x12))),
        (5, 2, ipv4(17, struct.pack(">HHHH", 40000, 53, 8, 0))),
    ])

    def test_saved_filters_without_rewriting(self):
        before = hashlib.sha256(self.CAPTURE).hexdigest()
        report = cr.apply_saved_filters(
            self.CAPTURE,
            {"https": {"protocol": 6, "destination_port": 443},
             "dns": {"protocol": 17, "port": 53}},
        )
        self.assertEqual(hashlib.sha256(self.CAPTURE).hexdigest(), before)
        self.assertEqual(report["filters"]["https"]["matched"], 1)
        self.assertEqual(report["filters"]["dns"]["matched"], 1)
        self.assertNotIn("payload", report["filters"]["https"]["matches"][0])

    def test_saved_filter_objects_and_validation(self):
        saved = [cr.SavedFilter("src", {"source": "192.0.2.1"})]
        report = cr.apply_saved_filters(self.CAPTURE, saved)
        self.assertEqual(report["filters"]["src"]["matched"], 3)
        with self.assertRaises(ValidationError):
            cr.apply_saved_filters(self.CAPTURE, [{"name": "x", "criteria": {"nope": 1}}])
        with self.assertRaises(ValidationError):
            cr.apply_saved_filters(
                self.CAPTURE,
                [cr.SavedFilter("dup", {}), cr.SavedFilter("dup", {})],
            )

    def test_typed_query_fields_and_limit(self):
        report = cr.query_packets(
            self.CAPTURE, {"version": 4, "protocol": 6, "after": 1}, max_results=1
        )
        self.assertEqual(report["matched"], 2)
        self.assertEqual(report["returned"], 1)
        self.assertTrue(report["truncated"])
        self.assertEqual(set(report["matches"][0]), {
            "timestamp", "linktype", "interface", "version", "protocol", "source",
            "destination", "source_port", "destination_port", "bytes",
        })

    def test_query_rejects_bad_types(self):
        for criteria in (
            {"protocol": "6"},
            {"source": "not-an-ip"},
            {"version": 5},
            {"direction": "sideways", "endpoint": "192.0.2.1"},
            {"min_bytes": -1},
        ):
            with self.subTest(criteria=criteria), self.assertRaises(ValidationError):
                cr.query_packets(self.CAPTURE, criteria)


class ExportTests(unittest.TestCase):
    """G-0546: exportação de metadados em CSV, JSON e Parquet."""

    def setUp(self):
        self.flows = tcp_flow_summary(list(iter_packets(cr.build_sanitized_capture("mixed"))))

    def test_csv_has_no_payloads(self):
        text = cr.export_flow_metadata(self.flows)
        reader = list(csv_rows(text))
        self.assertEqual(reader[0][0], "flow")
        self.assertGreater(len(reader), 1)
        self.assertNotIn("ping", text)
        for row in reader[1:]:
            self.assertEqual(len(row), 12)

    def test_json_export(self):
        import json

        rows = json.loads(cr.export_flow_metadata(self.flows, format="json"))
        self.assertEqual(len(rows), len(self.flows))
        self.assertTrue(all("payload" not in row for row in rows))

    def test_minimal_parquet_is_structurally_valid(self):
        data = cr.export_flow_metadata(self.flows, format="parquet")
        self.assertTrue(data.startswith(b"PAR1") and data.endswith(b"PAR1"))
        length = int.from_bytes(data[-8:-4], "little")
        footer = data[-8 - length : -8]
        metadata, offset = _thrift_struct(footer, 0)
        self.assertEqual(offset, len(footer))
        self.assertEqual(metadata[1], 1)
        self.assertEqual(metadata[3], len(self.flows))
        self.assertEqual(
            [element[4].decode("utf-8") for element in metadata[2]],
            ["schema", "flow", "protocol", "endpoint_a", "endpoint_b", "source",
             "destination", "source_port", "destination_port", "packets", "bytes",
             "first_seen", "last_seen"],
        )
        self.assertEqual(len(metadata[4][0][1]), 12)

    def test_bad_format(self):
        with self.assertRaises(ValidationError):
            cr.export_flow_metadata(self.flows, format="xlsx")

    def test_destination_never_targets_evidence_store(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            allowed = Path(folder) / "flows.csv"
            cr.export_flow_metadata(self.flows, destination=allowed)
            self.assertTrue(allowed.is_file())

            evidence_dir = Path(folder) / "case" / "evidence"
            evidence_dir.mkdir(parents=True)
            with self.assertRaises(ValidationError):
                cr.export_flow_metadata(self.flows, destination=evidence_dir / "flows.csv")
            self.assertEqual(list(evidence_dir.iterdir()), [])

            link = Path(folder) / "link.csv"
            link.symlink_to(allowed)
            with self.assertRaises(ValidationError):
                cr.export_flow_metadata(self.flows, destination=link)


def csv_rows(text: str):
    import csv

    return csv.reader(io.StringIO(text))


class ProvenanceTests(unittest.TestCase):
    """G-0547: hashes da captura e de cada log derivado."""

    def test_hashes_match_hashlib(self):
        capture = cr.build_sanitized_capture("icmp")
        derived = {"dns.log": b"linha\n"}
        report = cr.provenance_hashes(capture, derived)
        self.assertEqual(report["capture_sha256"], hashlib.sha256(capture).hexdigest())
        self.assertEqual(report["capture_sha512"], hashlib.sha512(capture).hexdigest())
        self.assertEqual(report["capture_bytes"], len(capture))
        self.assertEqual(report["derived"][0]["sha256"], hashlib.sha256(b"linha\n").hexdigest())

    def test_derived_must_be_mapping(self):
        with self.assertRaises(ValidationError):
            cr.provenance_hashes(cr.build_sanitized_capture("icmp"), [b"x"])


class CoverageTests(unittest.TestCase):
    """G-0548: cobertura de protocolos reconhecidos e não reconhecidos."""

    def test_recognized_and_unrecognized(self):
        packets = [
            (1.0, 101, ipv4(6, tcp(1, 2, 0x02))),
            (2.0, 101, ipv4(253, b"\x00" * 4)),
        ]
        report = cr.protocol_coverage(packets)
        self.assertEqual(report["recognized"], {"TCP": 1})
        self.assertEqual(report["unrecognized"], {"protocol-253": 1})
        self.assertEqual(report["coverage"]["ratio"], 0.5)


class MaskingTests(unittest.TestCase):
    """G-0549: mascaramento consistente de endereços privados."""

    def test_stable_pseudonyms(self):
        first = cr.mask_private_addresses("10.1.2.3 -> 172.16.0.9 -> 10.1.2.3")
        second = cr.mask_private_addresses("10.1.2.3 -> 172.16.0.9 -> 10.1.2.3")
        self.assertEqual(first, second)
        token = first.split(" -> ")[0]
        self.assertEqual(first.split(" -> ")[2], token)
        self.assertNotIn("10.1.2.3", first)

    def test_public_addresses_are_untouched(self):
        text = "192.0.2.1<->2001:db8::1"
        self.assertEqual(cr.mask_private_addresses(text), text)

    def test_shared_mapping_across_reports(self):
        mapping: dict[str, str] = {}
        a = cr.mask_private_addresses({"src": "192.168.1.10"}, mapping)
        b = cr.mask_private_addresses({"dst": "192.168.1.10"}, mapping)
        self.assertEqual(a["src"], b["dst"])
        self.assertIn("192.168.1.10", mapping)
        masked = cr.mask_private_addresses("fe80::1", mapping)
        self.assertEqual(masked, mapping["fe80::1"])

    def test_ipv6_and_keys(self):
        report = cr.mask_private_addresses({"10.0.0.1:1234": ["fe80::abcd"]})
        self.assertNotIn("10.0.0.1", str(report))
        self.assertNotIn("fe80::abcd", str(report))


if __name__ == "__main__":
    unittest.main()
