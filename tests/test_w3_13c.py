"""Tests for the area-13 lifecycle module (G-0635 .. G-0650).

All documents here are synthetic and local.  No network, credentials or real
advisories are used; the module under test performs no I/O of any kind.
"""

import json
import unittest
from datetime import date

from garbage_intel import vuln_lifecycle as vl
from garbage_intel.errors import ValidationError


GHSA = {
    "ghsa_id": "ghsa-1234-5678-90ab",
    "aliases": ["CVE-2024-12345", "PYSEC-2024-7"],
    "summary": "Example package issue",
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "example", "purl": "pkg:pypi/example"},
        "ranges": [{"type": "ECOSYSTEM", "events": [
            {"introduced": "0"}, {"fixed": "1.2.3"}]}],
        "versions": ["1.0.0"],
    }],
}

OSV = {
    "id": "PYSEC-2024-42",
    "aliases": ["CVE-2024-9999", "GHSA-abcd-efgh-ijkl"],
    "summary": "OSV example",
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "example"},
        "ranges": [{"type": "SEMVER", "events": [
            {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}],
    }],
}


class TestVersionsAndRanges(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(vl.parse_version("v1.2.3").release, (1, 2, 3))
        self.assertEqual(vl.parse_version("1.2").release, (1, 2))
        self.assertEqual(vl.parse_version("2.0.0-rc1").pre_rank, -1)
        self.assertIsNone(vl.parse_version("main"))

    def test_compare_versions(self):
        self.assertEqual(vl.compare_versions("1.2", "1.2.0"), 0)
        self.assertEqual(vl.compare_versions("1.2.3-rc1", "1.2.3"), -1)
        self.assertEqual(vl.compare_versions("2.0", "1.9"), 1)
        self.assertIsNone(vl.compare_versions("x", "1.0"))

    def test_version_status_boundaries(self):
        ranges = [{"type": "SEMVER", "events": [
            {"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}]
        self.assertEqual(vl.version_status("0.9", ranges), "not_affected")
        self.assertEqual(vl.version_status("1.2.2", ranges), "affected")
        self.assertEqual(vl.version_status("1.2.3", ranges), "not_affected")
        self.assertEqual(vl.version_status("???", ranges), "ambiguous")
        self.assertTrue(vl.is_affected_version("1.1", ranges))

    def test_validate_affected_range_rejects_bad_data(self):
        with self.assertRaises(ValidationError):
            vl.validate_affected_range({"package": {"ecosystem": "PyPI", "name": ""}})
        with self.assertRaises(ValidationError):
            vl.validate_affected_range({"package": {"ecosystem": "PyPI", "name": "x"},
                                        "ranges": [{"type": "SEMVER", "events": [
                                            {"introduced": "2.0"}, {"fixed": "1.0"}]}]})
        with self.assertRaises(ValidationError):
            vl.validate_affected_range({"package": {"ecosystem": "PyPI", "name": "x"},
                                        "ranges": [{"type": "SEMVER", "events": [
                                            {"introduced": "1.0", "fixed": "2.0"}]}]})


class TestAdvisories(unittest.TestCase):
    def test_ghsa_0635(self):
        advisory = vl.parse_ghsa(GHSA)
        self.assertEqual(advisory.source, "ghsa")
        self.assertEqual(advisory.source_id, "GHSA-1234-5678-90AB")
        self.assertEqual(advisory.cves, ("CVE-2024-12345",))
        self.assertEqual(advisory.affected[0].name, "example")
        self.assertEqual(advisory.to_dict()["identifier"], "CVE-2024-12345")
        with self.assertRaises(ValidationError):
            vl.parse_ghsa({"ghsa_id": "bad-id"})

    def test_osv_0636(self):
        advisory = vl.import_osv(OSV)
        self.assertEqual(advisory.source_id, "PYSEC-2024-42")
        self.assertEqual(advisory.affected[0].ecosystem, "PyPI")
        self.assertEqual(advisory.affected[0].ranges[0]["type"], "SEMVER")

    def test_native_identifier_0637(self):
        advisory = vl.import_osv(OSV)
        self.assertEqual(vl.native_identifier(advisory), "CVE-2024-9999")
        no_cve = dict(OSV)
        no_cve["aliases"] = ["GHSA-abcd-efgh-ijkl"]
        self.assertEqual(vl.native_identifier(vl.import_osv(no_cve)), "PYSEC-2024-42")
        self.assertEqual(vl.native_identifier({"id": "RUSTSEC-2024-1", "cves": []}),
                         "RUSTSEC-2024-1")


class TestMatchingAndTriage(unittest.TestCase):
    def test_classify_0638(self):
        matches = [
            {"identifier": "pkg:pypi/example@1.0", "method": "purl"},
            {"identifier": "cpe:2.3:a:vendor:product", "method": "cpe", "confidence": 0.99},
            {"identifier": "CVE-2024-1", "method": "exact"},
            {"identifier": "rule-x", "method": "heuristic", "confidence": 0.4},
        ]
        result = vl.classify_matches(matches)
        self.assertEqual([m.classification for m in result],
                         ["confirmed", "candidate", "confirmed", "candidate"])
        with self.assertRaises(ValidationError):
            vl.classify_matches([{"identifier": "x", "method": "unknown"}])

    def test_manual_review_0639(self):
        ranges = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}]
        review = vl.needs_manual_review("CVE-2024-1", "n/a", ranges)
        self.assertIsNotNone(review)
        self.assertIn("ambiguous", review.reason)
        self.assertIsNone(vl.needs_manual_review("CVE-2024-1", "0.5", ranges))

    def test_filters_0640(self):
        findings = [
            {"id": "a", "exposed_service": True, "environment": "production",
             "criticality": "critical"},
            {"id": "b", "exposed_service": False, "environment": "production",
             "criticality": "high"},
            {"id": "c", "exposed_service": True, "environment": "development",
             "criticality": "low"},
        ]
        self.assertEqual([f["id"] for f in vl.apply_filters(
            findings, exposed_service=True, environment="production",
            min_criticality="high")], ["a"])
        with self.assertRaises(ValidationError):
            vl.apply_filters(findings, environment="prod")


class TestRemediation(unittest.TestCase):
    def test_plan_0641(self):
        findings = [
            {"id": "CVE-2024-1", "version": "1.0.0"},
            {"id": "CVE-2024-2", "version": "1.0.0"},
        ]
        fixes = {"default": {"update_id": "upgrade-1.2", "target_version": "1.2.0"}}
        plan = vl.remediation_plan(findings, fixes)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0].count, 2)
        self.assertEqual(plan[0].finding_ids, ("CVE-2024-1", "CVE-2024-2"))
        self.assertEqual(plan[0].to_dict()["breaking"]["level"], "low")

    def test_breaking_risk_0642(self):
        self.assertEqual(vl.breaking_change_risk("1.2.0", "2.0.0").level, "high")
        self.assertEqual(vl.breaking_change_risk("0.4.0", "0.5.0").level, "high")
        self.assertEqual(vl.breaking_change_risk("1.2.0", "1.3.0").level, "low")
        self.assertEqual(vl.breaking_change_risk("x", "1.0").level, "unknown")

    def test_regression_test_0643(self):
        record = vl.record_regression_test("CVE-2024-1", "unit-suite", "pass",
                                           "fixture:tests/regression.log")
        self.assertEqual(record.to_dict()["evidence"], "fixture:tests/regression.log")
        with self.assertRaises(ValidationError):
            vl.record_regression_test("CVE-2024-1", "unit-suite", "pass", "")
        with self.assertRaises(ValidationError):
            vl.record_regression_test("CVE-2024-1", "unit-suite", "maybe", "log")


class TestPatchManagement(unittest.TestCase):
    PATCHES = [
        {"package": "openssl", "os": "linux", "status": "installed", "version": "3.0.1"},
        {"package": "curl", "os": "linux", "status": "pending", "version": "7.8"},
        {"package": "kernel", "os": "linux", "status": "missing", "version": ""},
    ]

    def test_import_0644(self):
        statuses = vl.import_patch_status(json.dumps({"patches": self.PATCHES}))
        self.assertEqual(len(statuses), 3)
        self.assertEqual(statuses[0].package, "openssl")
        self.assertEqual(statuses[1].status, "pending")
        with_secret = dict(self.PATCHES[0], password="do-not-store")
        self.assertEqual(vl.import_patch_status([with_secret])[0].to_dict(),
                         statuses[0].to_dict())
        with self.assertRaises(ValidationError):
            vl.import_patch_status("not json")

    def test_baseline_0645(self):
        statuses = vl.import_patch_status(self.PATCHES)
        baseline = {"openssl": "installed", "curl": "installed", "kernel": "installed"}
        groups = {"servers": ["openssl", "curl"], "edge": ["kernel"]}
        reports = vl.compare_patch_baseline(statuses, baseline, groups)
        self.assertEqual(reports[0].compliant, ("openssl",))
        self.assertEqual(reports[0].drifted, ("curl",))
        self.assertEqual(reports[1].drifted, ("kernel",))

    def test_coverage_0646(self):
        findings = [
            {"id": "CVE-2024-1", "environment": "production"},
            {"id": "CVE-2024-1", "environment": "production"},
            {"id": "CVE-2024-2", "environment": "staging"},
        ]
        matrix = vl.coverage_matrix(findings, ["production", "staging"])
        self.assertEqual(matrix["rows"][0]["counts"], {"production": 2, "staging": 0})
        self.assertEqual(matrix["rows"][0]["covered"], 1)


class TestExceptions(unittest.TestCase):
    def test_false_positive_0647(self):
        fp = vl.register_false_positive({
            "finding_id": "CVE-2024-1",
            "reproduction_rule": "not-reachable-from-network",
            "rationale": "component not deployed",
            "decided_on": "2024-01-01",
            "valid_until": "2024-06-01",
        })
        self.assertTrue(vl.is_valid(fp, "2024-03-01"))
        self.assertFalse(vl.is_valid(fp, "2024-07-01"))
        with self.assertRaises(ValidationError):
            vl.register_false_positive({"finding_id": "x", "reproduction_rule": "",
                                        "rationale": "r", "decided_on": "2024-01-01",
                                        "valid_until": "2024-06-01"})

    def test_reopen_0648(self):
        fp = vl.register_false_positive({
            "finding_id": "CVE-2024-1", "reproduction_rule": "rule",
            "rationale": "r", "decided_on": "2024-01-01", "valid_until": "2024-12-31",
        })
        findings = [{"id": "CVE-2024-1"}, {"id": "CVE-2024-2"}]
        evidence = {
            "CVE-2024-1": {"contradicts_rule": True, "detail": "new repro succeeded"},
            "CVE-2024-2": {"contradicts_rule": True, "detail": "no exception"},
        }
        reopened = vl.reevaluate_exceptions(findings, [fp], evidence,
                                            on_date="2024-06-01")
        self.assertEqual([r.finding_id for r in reopened], ["CVE-2024-1"])
        not_contradicted = {"CVE-2024-1": {"contradicts_rule": False}}
        self.assertEqual(vl.reevaluate_exceptions(findings, [fp], not_contradicted,
                                                  on_date="2024-06-01"), [])
        expired = vl.reevaluate_exceptions(findings, [fp], evidence,
                                           on_date="2025-01-01")
        self.assertEqual(expired, [])


class TestExport(unittest.TestCase):
    DECISIONS = [
        {"vulnerability": "CVE-2024-1", "status": "not_affected",
         "products": ["pkg:pypi/example@1.0"],
         "justification": "component_not_present"},
        {"vulnerability": {"@id": "GHSA-abcd-efgh-ijkl"}, "status": "affected",
         "products": ["pkg:pypi/example@2.0"]},
    ]

    def test_vex_0649(self):
        doc = vl.export_vex(self.DECISIONS)
        self.assertEqual(doc["statement"][0]["status"], "not_affected")
        self.assertEqual(doc["statement"][1]["vulnerability"]["@id"],
                         "GHSA-abcd-efgh-ijkl")
        with self.assertRaises(ValidationError):
            vl.export_vex([{"vulnerability": "CVE-1", "status": "maybe",
                            "products": []}])

    def test_vdr_0649(self):
        doc = vl.export_cdx_vdr(self.DECISIONS)
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["vulnerabilities"][0]["analysis"]["state"], "not_affected")
        self.assertEqual(doc["vulnerabilities"][1]["analysis"]["state"], "exploitable")
        with self.assertRaises(ValidationError):
            vl.export_cdx_vdr([{"vulnerability": "CVE-1", "status": "unknown"}])

    def test_schema_validator(self):
        with self.assertRaises(ValidationError):
            vl.validate_schema({"a": 1}, {"type": "object", "required": ["b"]})


class TestFixtures(unittest.TestCase):
    def test_fixtures_0650(self):
        fixtures = vl.build_fixtures()
        self.assertGreaterEqual(len(fixtures), 12)
        report = vl.validate_fixtures()
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["passed"], report["total"])


class TestGapClosures(unittest.TestCase):
    """Regressions for the W10 audit of G-0635..G-0650."""

    def test_osv_ghsa_identifier_0636(self):
        advisory = vl.import_osv({"id": "GHSA-h45f-rjvw-2wc2",
                                  "affected": [
                                      {"package": {"ecosystem": "PyPI", "name": "example"}}]})
        self.assertEqual(advisory.source_id, "GHSA-h45f-rjvw-2wc2")
        self.assertEqual(vl.native_identifier(advisory), "GHSA-h45f-rjvw-2wc2")
        with self.assertRaises(ValidationError):
            vl.import_osv({"id": "not-an-id", "affected": []})

    def test_native_identifier_alias_in_mapping_0637(self):
        self.assertEqual(
            vl.native_identifier({"id": "PYSEC-2024-42",
                                  "aliases": ["GHSA-abcd-efgh-ijkl", "cve-2024-4242"]}),
            "CVE-2024-4242",
        )

    def test_baseline_os_qualified_keys_0645(self):
        current = [
            {"package": "openssl", "os": "linux", "status": "installed", "version": "3.0"},
            {"package": "openssl", "os": "windows", "status": "pending", "version": "3.0"},
        ]
        groups = {"servers": ["openssl"]}
        linux = vl.compare_patch_baseline(
            current, {"openssl|linux": "installed"}, groups)[0]
        self.assertEqual(linux.compliant, ("openssl",))
        windows = vl.compare_patch_baseline(
            current, {"openssl|windows": "installed"}, groups)[0]
        self.assertEqual(windows.drifted, ("openssl",))
        # Unqualified keys keep the legacy bare-name lookup (last OS wins).
        by_name = vl.compare_patch_baseline(
            current, {"openssl": "installed"}, groups)[0]
        self.assertEqual(by_name.drifted, ("openssl",))

    def test_export_requires_products_0649(self):
        with self.assertRaises(ValidationError):
            vl.export_vex([{"vulnerability": "CVE-2024-1", "status": "affected",
                            "products": []}])
        with self.assertRaises(ValidationError):
            vl.export_cdx_vdr([{"vulnerability": "CVE-2024-1", "status": "affected",
                                "products": []}])
        with self.assertRaises(ValidationError):
            vl.validate_schema([], {"type": "array", "minItems": 1})
        doc = vl.export_vex([{"vulnerability": "CVE-2024-1", "status": "affected",
                              "products": ["pkg:pypi/example@1.0"]}])
        self.assertEqual(len(doc["statement"]), 1)


if __name__ == "__main__":
    unittest.main()
