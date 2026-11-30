"""Regressões do fechamento de lacunas G-0535..G-0550 (W10-11C).

Todas as entradas são sintéticas e construídas em memória (ou em arquivos
temporários locais); nenhum teste abre socket, baixa captura ou escreve PCAP.
Somente ``tests.test_w3_11c`` e este módulo são executados para esta mudança.
"""

from __future__ import annotations

import inspect
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import capture_review as cr
from garbage_intel.errors import ValidationError

SRC = bytes([192, 0, 2, 1])
DST = bytes([192, 0, 2, 2])


def ipv4(protocol: int, payload: bytes) -> bytes:
    return (
        struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0,
            SRC, DST,
        )
        + payload
    )


def igmp_v3_report(*groups: bytes) -> bytes:
    records = b"".join(struct.pack(">BBH4s", 1, 0, 0, group) for group in groups)
    return struct.pack(">BBH", 0x22, 0, 0) + records


class GapRegressionTests(unittest.TestCase):
    """Uma regressão por lacuna corrigida."""

    def test_g0536_igmpv3_reports_use_each_group_record(self):
        body = igmp_v3_report(bytes([239, 1, 2, 3]), bytes([239, 1, 2, 9]))
        report = cr.multicast_summary([(1.0, 101, ipv4(2, body))])
        self.assertEqual(
            report["igmp"]["groups"], {"239.1.2.3": 1, "239.1.2.9": 1}
        )
        self.assertEqual(report["igmp"]["by_type"], {"0x22": 1})

    def test_g0536_igmpv3_source_addresses_are_skipped(self):
        record = struct.pack(">BBH4s", 1, 0, 2, bytes([239, 1, 2, 3]))
        record += bytes([203, 0, 113, 1]) + bytes([203, 0, 113, 2])
        body = struct.pack(">BBH", 0x22, 0, 0) + record
        report = cr.multicast_summary([(1.0, 101, ipv4(2, body))])
        self.assertEqual(report["igmp"]["groups"], {"239.1.2.3": 1})

    def test_g0536_truncated_v3_record_is_reported(self):
        body = struct.pack(">BBH", 0x22, 0, 0) + struct.pack(
            ">BBH4s", 1, 0, 2, bytes([239, 1, 2, 3])
        )
        report = cr.multicast_summary([(1.0, 101, ipv4(2, body))])
        self.assertTrue(any("IGMPv3" in note for note in report["limitations"]))

    def test_g0539_signature_window_uses_earliest_and_latest(self):
        lines = "\n".join(
            [
                '{"timestamp":"2026-01-02T00:00:00Z","event_type":"alert",'
                '"alert":{"signature_id":7}}',
                '{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert",'
                '"alert":{"signature_id":7}}',
            ]
        )
        group = cr.import_eve_json(lines)["alerts_by_signature"]["7"]
        self.assertEqual(group["first_seen"], "2026-01-01T00:00:00Z")
        self.assertEqual(group["last_seen"], "2026-01-02T00:00:00Z")

    def test_g0538_and_g0539_truncated_only_when_more_records_exist(self):
        log = (
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
            "1\tU\t192.0.2.1\t1\t192.0.2.2\t2\ttcp\n"
        )
        self.assertFalse(cr.import_zeek_logs(log, max_records=1)["truncated"])
        extra = log + "2\tV\t192.0.2.1\t1\t192.0.2.2\t2\ttcp\n"
        self.assertTrue(cr.import_zeek_logs(extra, max_records=1)["truncated"])
        one = '{"event_type":"flow","timestamp":"1"}\n'
        self.assertFalse(cr.import_eve_json(one, max_records=1)["truncated"])
        self.assertTrue(
            cr.import_eve_json(one + one, max_records=1)["truncated"]
        )

    def test_g0540_correlation_rejects_more_than_max_records(self):
        with patch.object(cr, "MAX_RECORDS", 3):
            with self.assertRaises(ValidationError):
                cr.correlate_eve([{"event_type": "stats"}] * 4)

    def test_g0544_and_g0545_packet_input_respects_limits(self):
        packets = [(1.0, 101, ipv4(1, b"\x00" * 4))] * 4
        with patch.object(cr, "MAX_RECORDS", 3):
            with self.assertRaises(ValidationError):
                cr.query_packets(packets, {})
        with patch.object(cr, "MAX_INPUT_BYTES", 10):
            with self.assertRaises(ValidationError):
                cr.query_packets(cr.build_sanitized_capture("icmp"), {})

    def test_g0546_all_formats_clip_long_text_fields(self):
        long_key = "A" * (cr.MAX_FIELD_CHARS + 100)
        flows = [{"flow": long_key, "protocol": "TCP"}]
        rows = json.loads(cr.export_flow_metadata(flows, format="json"))
        self.assertEqual(rows[0]["flow"], "A" * cr.MAX_FIELD_CHARS + "…")
        csv_text = cr.export_flow_metadata(flows, format="csv")
        self.assertEqual(
            csv_text.splitlines()[1].split(",")[0],
            "A" * cr.MAX_FIELD_CHARS + "…",
        )
        parquet = cr.export_flow_metadata(flows, format="parquet")
        self.assertTrue(parquet.startswith(b"PAR1"))

    def test_g0547_oversized_local_file_is_not_hashed_as_inline_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "oversized.log"
            with path.open("wb") as handle:  # arquivo esparso: sem consumo de disco
                handle.truncate(cr.MAX_INPUT_BYTES + 1)
            with self.assertRaises(ValidationError):
                cr.provenance_hashes(
                    cr.build_sanitized_capture("icmp"), {str(path): str(path)}
                )
            small = Path(folder) / "small.log"
            small.write_bytes(b"linha\n")
            report = cr.provenance_hashes(
                cr.build_sanitized_capture("icmp"), {str(small): str(small)}
            )
            self.assertEqual(report["derived"][0]["bytes"], len(b"linha\n"))

    def test_no_duplicate_module_and_no_offline_regression(self):
        module = Path(inspect.getfile(cr))
        self.assertEqual(module.name, "capture_review.py")
        self.assertEqual(
            list(module.parent.glob("capture_review*.py")), [module]
        )
        source = module.read_text(encoding="utf-8")
        for forbidden in ("import socket", "import subprocess", "import requests",
                          "from urllib.request", "scapy"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
