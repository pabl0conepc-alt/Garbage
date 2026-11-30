"""Regression tests for the twelve confirmed findings in W5_VERIFY_05."""

from __future__ import annotations

import unittest

from garbage_intel import vuln_context as vc
from garbage_intel import vuln_lifecycle as vl
from garbage_intel.net_protocol_forensics import dhcp_transactions, http2_metadata

try:  # unittest discover puts ``tests/`` on sys.path
    from test_w3_11b import HTTP2_PREFACE, dhcp, dhcp_option, http2_frame, tcp, udp
except ImportError:  # ``python -m unittest tests.test_w6_fix_03``
    from tests.test_w3_11b import HTTP2_PREFACE, dhcp, dhcp_option, http2_frame, tcp, udp

V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


class TestW40501ModuleUnification(unittest.TestCase):
    def test_both_w3_13_lineages_are_importable(self):
        # The add/add merge collapse must not drop either API.
        self.assertTrue(hasattr(vl, "TriageQueue"))
        self.assertTrue(hasattr(vl, "compare_patch_baseline"))
        self.assertTrue(hasattr(vl, "import_patch_status"))


class TestW40502MacroVectorTable(unittest.TestCase):
    def test_eq_tables_cover_every_combination(self):
        self.assertEqual(len(vc._CVSS40_EQ1_TABLE), 4 * 3 * 3)
        self.assertEqual(len(vc._CVSS40_EQ2_TABLE), 2 * 2)
        self.assertEqual(len(vc._CVSS40_EQ3_TABLE), 3 * 3 * 3)
        self.assertEqual(len(vc._CVSS40_EQ4_TABLE), 3 * 4 * 4 * 4 * 4)
        self.assertEqual(len(vc._CVSS40_EQ6_TABLE), 3 * 3 * 3 * 3 * 3 * 3)

    def test_first_table_24_examples(self):
        # FIRST Table 24: AV:L/PR:N/UI:N is a level-1 member (PR:N and UI:N),
        # represented by the highest-severity vector AV:A/PR:N/UI:N.
        vector = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        parsed = vc.parse_cvss(vector)
        self.assertEqual(vc._cvss40_macrovector(parsed.metrics), "100200")
        self.assertEqual(parsed.base_score, 8.6)  # official FIRST reference score
        self.assertEqual(vc._CVSS40_EQ1_TABLE[("P", "N", "N")], 2)
        self.assertEqual(vc._CVSS40_EQ1_TABLE[("A", "L", "P")], 2)
        self.assertEqual(vc._CVSS40_EQ1_TABLE[("N", "N", "N")], 0)

    def test_modified_sequential_impact_defaults_to_base(self):
        # Safety (S) belongs to MSI/MSA (FIRST sec. 4.2.1), never to base SI/SA.
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N/MSI:S"
        self.assertEqual(vc._cvss40_macrovector(vc.parse_cvss(vector).metrics), "000000")


class TestW40503Roundup(unittest.TestCase):
    def test_roundup_is_ceiling_to_one_decimal(self):
        self.assertEqual(vc._roundup(4.02), 4.1)
        self.assertEqual(vc._roundup(4.0), 4.0)
        self.assertEqual(vc._roundup(9.944), 10.0)

    def test_v40_uses_roundup_not_half_up(self):
        vector = V40.replace("SC:N/SI:N/SA:N", "SC:H/SI:H/SA:N")
        self.assertEqual(vc.parse_cvss(vector).base_score, 10.0)

    def test_scoring_survives_disabled_half_up_helper(self):
        original = vc._round1

        def forbidden(_value):
            raise AssertionError("CVSS v4.0 must not use half-up rounding")

        vc._round1 = forbidden
        try:
            self.assertEqual(vc.parse_cvss(V40).base_score, 9.3)
        finally:
            vc._round1 = original


class TestW40504MetricValueValidation(unittest.TestCase):
    def test_out_of_domain_values_are_rejected(self):
        for metric in ("MAV", "CR", "E"):
            with self.subTest(metric=metric):
                with self.assertRaises(vc.VulnContextError):
                    vc.parse_cvss(V40 + f"/{metric}:Z")

    def test_x_values_remain_valid(self):
        parsed = vc.parse_cvss(
            V40 + "/E:X/CR:X/IR:X/AR:X/MAV:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X"
        )
        self.assertEqual(parsed.base_score, 9.3)


class TestW40505HpackBounds(unittest.TestCase):
    def test_invalid_dynamic_index_is_ignored(self):
        stream = HTTP2_PREFACE + http2_frame(1, 0x04, 1, b"\xff\x00")
        result = http2_metadata([tcp(stream, dport=80)])[0]
        self.assertEqual(result["headers"], [])
        self.assertEqual(result["undecodable_blocks"], 1)


class TestW40506CpeEscapes(unittest.TestCase):
    def test_escaped_colon_survives_normalization(self):
        cpe = r"cpe:2.3:a:acme:my\:product:1.0:*:*:*:*:*:*:*"
        linked = vc.associate_cpe("my-product", cpe)
        self.assertEqual(len(vc._split_cpe(linked["cpe"])), 13)
        self.assertIn(r"my\:product", linked["cpe"])
        self.assertTrue(vc.validate_cpe(linked["cpe"]).valid)


class TestW40507VexProductScope(unittest.TestCase):
    def setUp(self):
        self.advisory = vc.record_advisory(
            "VEN-1", "lib", "CVE-2024-0001", "affected", source="vendor"
        )
        self.inventory = [{"product": "lib", "version": "1.0"}]

    def run_vex(self, product):
        statement = vc.parse_vex([{
            "cve": "CVE-2024-0001", "product": product, "status": "not_affected",
            "justification": "component not reachable",
        }])
        return vc.compare_inventory_to_advisories(
            self.inventory, [self.advisory], vex_statements=statement
        )

    def test_other_product_does_not_apply(self):
        self.assertEqual(self.run_vex("other-product")[0]["vex_status"], "unknown")

    def test_matching_product_applies(self):
        self.assertEqual(self.run_vex("lib")[0]["vex_status"], "not_affected")


class TestW40508GeneratorInventory(unittest.TestCase):
    def test_eol_records_do_not_consume_inventory(self):
        advisory = vc.record_advisory(
            "VEN-1", "lib", "CVE-2024-0002", "affected", source="vendor"
        )
        inventory = (item for item in [{"product": "lib", "version": "1.0"}])
        eol = (record for record in vc.parse_eol_catalog([{
            "product": "lib", "version": "1.0", "eol_date": "2025-01-01",
        }]))
        rows = vc.compare_inventory_to_advisories(
            inventory, [advisory], eol_records=eol, reference_date="2026-01-01"
        )
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["out_of_maintenance"])


class TestW40509BaselineOrder(unittest.TestCase):
    def test_baseline_is_order_independent(self):
        baseline = {"openssl": "installed"}
        groups = {"servers": ["openssl"]}
        installed = {"package": "openssl", "os": "linux", "status": "installed"}
        missing = {"package": "openssl", "os": "windows", "status": "missing"}
        for current in ([installed, missing], [missing, installed]):
            with self.subTest(current=current):
                report = vl.compare_patch_baseline(current, baseline, groups)[0]
                self.assertEqual(report.compliant, ())
                self.assertEqual(report.drifted, ("openssl",))


class TestW40510EolDateBoundary(unittest.TestCase):
    def test_exact_eol_date_is_out_of_maintenance(self):
        record = vc.EOLRecord("lib", "1.0", "2025-01-01")
        self.assertTrue(vc.is_end_of_life(record, "2025-01-01"))
        entry = vc.build_eol_calendar([record], [{"product": "lib", "version": "1.0"}],
                                      "2025-01-01")[0]
        self.assertEqual(entry["days_remaining"], 0)
        self.assertTrue(entry["out_of_maintenance"])
        self.assertFalse(entry["approaching"])


class TestW40511DhcpLimit(unittest.TestCase):
    def test_transaction_limit_has_no_empty_extra_group(self):
        packets = [
            udp(dhcp(1, index.to_bytes(4, "big"), dhcp_option(53, b"\x01")),
                timestamp=100.0 + index * 0.001, sport=68, dport=67)
            for index in range(10001)
        ]
        groups = dhcp_transactions(packets)
        self.assertEqual(len(groups), 10000)
        self.assertTrue(all(group["messages"] for group in groups))


class TestW40512SanitizeConfig(unittest.TestCase):
    def test_api_key_variant_is_redacted(self):
        ledger = vl.ImportLedger()
        run = ledger.record(tool="scanner", config={"API-KEY": "supersecret123", "mode": "fast"})
        self.assertNotIn("api-key", run.config)
        self.assertNotIn("supersecret123", repr(run.config))
        self.assertEqual(run.config["mode"], "fast")


if __name__ == "__main__":
    unittest.main()
