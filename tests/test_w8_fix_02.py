"""Regressões de W6-REVIEW-02 (R02-N1..N6), com decisões documentadas em docs/W8_FIX_02.md.

Somente stdlib, dados sintéticos e diretórios temporários; nenhuma rede, nenhum
subprocesso e nenhum documento proibido.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import capture_review as cr
from garbage_intel import resilience_checks as rc
from garbage_intel import vuln_context as vc
from garbage_intel.errors import ValidationError

V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class TestR02N1Nomenclature(unittest.TestCase):
    """X = 'Not Defined' must not relabel a base score as CVSS-BTE."""

    def test_not_defined_metrics_keep_base_nomenclature(self):
        self.assertEqual(vc.parse_cvss(V40).nomenclature, "CVSS-B")
        not_defined = V40 + "/E:X/CR:X/IR:X/AR:X/MAV:X/MSI:X/MSA:X"
        parsed = vc.parse_cvss(not_defined)
        self.assertEqual(parsed.nomenclature, "CVSS-B")
        self.assertEqual(parsed.base_score, vc.parse_cvss(V40).base_score)
        self.assertEqual(vc.parse_cvss(V31 + "/E:X/CR:X").nomenclature, "CVSS-B")

    def test_explicit_threat_or_environmental_metrics_do_change_it(self):
        self.assertEqual(vc.parse_cvss(V40 + "/E:P").nomenclature, "CVSS-BTE")
        self.assertEqual(vc.parse_cvss(V40 + "/CR:H").nomenclature, "CVSS-BTE")
        self.assertEqual(vc.parse_cvss(V31 + "/E:F").nomenclature, "CVSS-BTE")


class TestR02N2ExportDestination(unittest.TestCase):
    """The resolved path itself, not only its parent, must be checked."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_destination_named_evidence_is_refused(self):
        destination = self.root / "evidence"
        with self.assertRaises(ValidationError):
            cr.export_flow_metadata([], format="csv", destination=destination)
        self.assertFalse(destination.exists())

    def test_regular_file_named_evidence_is_refused(self):
        destination = self.root / "case" / "evidence"
        destination.parent.mkdir()
        destination.write_bytes(b"keep")
        with self.assertRaises(ValidationError):
            cr.export_flow_metadata([], format="csv", destination=destination)
        self.assertEqual(destination.read_bytes(), b"keep")

    def test_nested_and_symlinked_evidence_is_refused(self):
        evidence = self.root / "case" / "evidence"
        (evidence / "nested").mkdir(parents=True)
        with self.assertRaises(ValidationError):
            cr.export_flow_metadata([], destination=evidence / "nested" / "f.csv")
        link = self.root / "alias"
        link.symlink_to(evidence / "nested", target_is_directory=True)
        with self.assertRaises(ValidationError):
            cr.export_flow_metadata([], destination=link / "f.csv")

    def test_ordinary_destination_still_works(self):
        destination = self.root / "exports" / "flows.csv"
        destination.parent.mkdir()
        cr.export_flow_metadata([], format="csv", destination=destination)
        self.assertTrue(destination.is_file())
        self.assertIn(b"flow", destination.read_bytes())


class TestR02N3AdvisoryPrecedence(unittest.TestCase):
    """Vendor advisories: newest publication wins, ties are deterministic."""

    def _advisory(self, aid, status, published, **kwargs):
        return vc.record_advisory(
            aid, "lib", "CVE-2021-0001", status, source=aid, published=published, **kwargs
        )

    def test_newest_vendor_advisory_wins_in_either_input_order(self):
        old = self._advisory("V-OLD", "affected", "2024-01-01")
        new = self._advisory("V-NEW", "fixed", "2024-06-01", fixed_versions=["2.0"])
        for advisories in ([old, new], [new, old]):
            with self.subTest(order=[a.advisory_id for a in advisories]):
                status = vc.resolve_fix_status(advisories, "CVE-2021-0001", "lib")
                self.assertEqual(status["status"], "fixed")
                self.assertEqual(status["source"], "V-NEW")
                self.assertTrue(status["primary"])

    def test_undated_advisories_fall_back_deterministically(self):
        first = self._advisory("V-A", "affected", "")
        second = self._advisory("V-B", "fixed", "")
        for advisories in ([first, second], [second, first]):
            self.assertEqual(
                vc.resolve_fix_status(advisories, "CVE-2021-0001", "lib")["status"],
                "fixed",
            )

    def test_aggregator_never_overrides_a_vendor(self):
        vendor = self._advisory("V-1", "fixed", "2024-01-01")
        aggregator = vc.record_advisory(
            "AGG-1", "lib", "CVE-2021-0001", "affected",
            source="Aggregador", source_type="aggregator", published="2025-01-01",
        )
        for advisories in ([vendor, aggregator], [aggregator, vendor]):
            status = vc.resolve_fix_status(advisories, "CVE-2021-0001", "lib")
            self.assertEqual(status["status"], "fixed")
            self.assertTrue(status["primary"])


class TestR02N4Eq1Spec(unittest.TestCase):
    """FIRST v4.0 Table 24: membership != the three highest-severity vectors."""

    def test_eq1_constraints_follow_table_24(self):
        table = vc._CVSS40_EQ1_TABLE
        self.assertEqual(table[("N", "N", "N")], 0)
        for key in (("L", "N", "N"), ("A", "N", "N"), ("N", "L", "N"), ("N", "N", "P")):
            self.assertEqual(table[key], 1, key)
        for key in (("P", "N", "N"), ("A", "L", "P")):
            self.assertEqual(table[key], 2, key)

    def test_av_local_pr_none_ui_none_is_level_one(self):
        vector = V40.replace("AV:N", "AV:L")
        parsed = vc.parse_cvss(vector)
        self.assertEqual(vc._cvss40_macrovector(parsed.metrics), "100200")
        self.assertEqual(parsed.base_score, 8.6)


class TestR02N5NoSubprocess(unittest.TestCase):
    """No path, not even allow_execution=True, may spawn a child process."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.module = Path(self.temporary.name) / "parser.py"
        self.module.write_text("def run(payload):\n    return len(payload)\n", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def test_module_has_no_subprocess_capability(self):
        self.assertFalse(hasattr(rc, "subprocess"))
        self.assertFalse(hasattr(rc, "_RUNNER_SOURCE"))

    def test_allow_execution_is_inert(self):
        with mock.patch("subprocess.run",
                        side_effect=AssertionError("subprocess must not start")) as run, \
             mock.patch("subprocess.Popen",
                        side_effect=AssertionError("Popen must not start")) as popen:
            for flag in (False, True):
                with self.subTest(allow_execution=flag):
                    result = rc.isolated_parse(
                        self.module, "run", b"hello", allow_execution=flag
                    )
                    self.assertFalse(result["ok"])
                    self.assertIsNone(result["value"])
                    self.assertEqual(result["engine"], "disabled")
                    self.assertIn("allow_execution=True", result["error"])
        run.assert_not_called()
        popen.assert_not_called()


class TestR02N6SafetyIsModifiedOnly(unittest.TestCase):
    """FIRST sec. 4.2.1: Safety S belongs to MSI/MSA, not base SI/SA."""

    def test_base_safety_values_are_rejected(self):
        for metric in ("SI", "SA"):
            with self.subTest(metric=metric):
                vector = V40.replace(f"/{metric}:N", f"/{metric}:S")
                with self.assertRaises(vc.VulnContextError):
                    vc.parse_cvss(vector)

    def test_modified_safety_values_are_accepted(self):
        for metric in ("MSI", "MSA"):
            with self.subTest(metric=metric):
                parsed = vc.parse_cvss(V40 + f"/{metric}:S")
                self.assertEqual(parsed.nomenclature, "CVSS-BTE")
                self.assertEqual(vc._cvss40_macrovector(parsed.metrics)[3], "0")


if __name__ == "__main__":
    unittest.main()
