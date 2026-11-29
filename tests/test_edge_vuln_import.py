"""Edge cases of vulnerability export normalisation (G-0601/0602/0603).

Complements ``test_vuln_import.py`` with secret-shape boundaries, scalar and
severity validation, SARIF fallback chains, namespaced XML and dispatch errors.
All tokens below are invented; none is a live credential.
"""

import json
import unittest
from unittest.mock import patch

from garbage_intel import vuln_import as vi
from garbage_intel.vuln_import import (
    Finding,
    VulnImportError,
    import_gvm_xml,
    import_sarif,
    normalize,
    normalize_severity,
    redact_secrets,
    severity_from_nessus,
    severity_from_score,
    severity_from_text,
)


class SecretRedactionEdgeTests(unittest.TestCase):
    def test_every_secret_shape_is_redacted_and_redaction_is_idempotent(self):
        messages = (
            "JWT eyJabcdefghij.klmnopqrst.uvwxyz1234 done",
            "cloud AKIAABCDEFGHIJKLMNOP ASIAABCDEFGHIJKLMNOP "
            "ghp_ABCDEFGHIJKLMNOPQRST gho_ABCDEFGHIJKLMNOPQRST "
            "xoxb-abcdefghij sk-abcdefghijklmnop done",
            "url https://user:pw@example.org/x?token=abcdefghij&key=secret123 done",
            "xml <Password>hunter2</Password> and <secret>abc123</secret> done",
            'assignment password="hunter2" api_key: abcdefgh done',
        )
        values = (
            "eyJabcdefghij", "AKIAABCDEFGHIJKLMNOP", "ghp_ABCDEFGHIJKLMNOPQRST",
            "xoxb-abcdefghij", "sk-abcdefghijklmnop", "hunter2", "pw@",
            "abcdefghij", "secret123", "abc123", "dXNlcjpwYXNzd29yZA==",
        )
        for message in messages:
            with self.subTest(message=message[:40]):
                result = redact_secrets(message)
                self.assertIn("[REDACTED]", result)
                for value in values:
                    self.assertNotIn(value, result)
                self.assertEqual(redact_secrets(result), result)

    def test_near_miss_tokens_are_left_alone(self):
        message = (
            "AKIA" + "A" * 15 + " " + "ghp_" + "a" * 15 + " "
            + "xoxb-" + "a" * 9 + " " + "AIza" + "a" * 29
        )
        self.assertEqual(redact_secrets(message), message)

    def test_non_scalar_text_is_rejected(self):
        with self.assertRaises(VulnImportError):
            redact_secrets({"password": "x"})
        self.assertEqual(redact_secrets(None), "")


class SeverityEdgeTests(unittest.TestCase):
    def test_label_aliases_and_unknown_values(self):
        self.assertEqual(severity_from_text("Critical"), "critical")
        self.assertEqual(severity_from_text("MODERATE"), "medium")
        self.assertEqual(severity_from_text("informational"), "info")
        self.assertEqual(severity_from_text("false positive"), "info")
        self.assertEqual(severity_from_text("something else"), "unknown")
        self.assertEqual(severity_from_score("10"), "critical")
        self.assertEqual(severity_from_score("10.1"), "unknown")
        self.assertEqual(severity_from_score("-1"), "unknown")
        self.assertEqual(severity_from_score(float("nan")), "unknown")
        self.assertEqual(normalize_severity(True), "unknown")
        self.assertEqual(severity_from_nessus("5"), "unknown")
        self.assertEqual(severity_from_nessus("HIGH"), "high")


class FindingApiEdgeTests(unittest.TestCase):
    def test_mapping_api_and_field_allowlist(self):
        finding = normalize(
            {"tool": "manual", "id": "CVE-1", "severity": "low",
             "target": "host", "evidence": "note", "raw_ref": "ref"},
            fmt="finding",
        )[0]
        self.assertEqual(tuple(finding.to_dict()), vi.FIELDS)
        self.assertEqual(finding.get("unknown"), "")
        self.assertEqual(finding.get("unknown", None), None)
        with self.assertRaises(KeyError):
            finding["unknown"]

    def test_target_urls_keep_the_host_and_drop_credentials(self):
        finding = normalize(
            {"tool": "manual", "id": "i", "severity": "low",
             "target": "https://user:pw@example.org:8443/path?token=abcdefghij#frag",
             "evidence": "e", "raw_ref": "r"},
            fmt="finding",
        )[0]
        self.assertNotIn("pw@", finding.target)
        self.assertIn("example.org:8443", finding.target)
        # A bracketed redaction placeholder makes urlsplit reject the URL, so
        # the already-redacted text is kept verbatim (documented behaviour).
        self.assertIn("token=[REDACTED]", finding.target)

        invalid = normalize(
            {"tool": "manual", "id": "i", "severity": "low",
             "target": "https://host:notaport/x", "evidence": "e", "raw_ref": "r"},
            fmt="finding",
        )[0]
        self.assertEqual(invalid.target, "https://host:notaport/x")


class SarifEdgeTests(unittest.TestCase):
    def test_rule_level_fallback_logical_location_and_bad_index(self):
        document = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "T", "rules": [{
                    "id": "r1", "defaultConfiguration": {"level": "warning"},
                }]}},
                "results": [{
                    "ruleIndex": 0,
                    "properties": {"security-severity": "not-a-score"},
                    "message": {"text": "hi"},
                    "locations": ["noise", {"logicalLocations": [{"name": "pkg.fn"}]}],
                }],
            }],
        }
        finding = import_sarif(document)[0]
        self.assertEqual(finding.id, "r1")
        self.assertEqual(finding.severity, "medium")  # rule defaultConfiguration
        self.assertEqual(finding.target, "pkg.fn")
        self.assertEqual(finding.evidence, "hi")

        document["runs"][0]["results"][0]["ruleIndex"] = 99
        orphan = import_sarif(document)[0]
        self.assertEqual(orphan.id, "unknown")  # out-of-range index selects no rule
        self.assertEqual(orphan.severity, "unknown")

    def test_bom_is_stripped_and_bad_structures_are_rejected(self):
        document = b'\xef\xbb\xbf{"version":"2.1.0","runs":[]}'
        with self.assertRaises(VulnImportError):
            import_sarif(document)
        for bad in ({"runs": {}}, {"runs": [1]},
                    {"runs": [{"tool": {"driver": {}}, "results": [1]}]}):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(VulnImportError):
                import_sarif(bad)

    def test_max_findings_is_enforced_across_runs(self):
        document = {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "A"}},
                 "results": [{"ruleId": f"a{i}", "message": {"text": "x"}} for i in range(2)]},
                {"tool": {"driver": {"name": "B"}},
                 "results": [{"ruleId": f"b{i}", "message": {"text": "x"}} for i in range(2)]},
            ],
        }
        with patch.object(vi, "MAX_FINDINGS", 3):
            findings = import_sarif(document)
        self.assertEqual([item.tool for item in findings], ["A", "A", "B"])


class XmlEdgeTests(unittest.TestCase):
    def test_gvm_handles_namespaces_port_ranges_and_cvss_fallback(self):
        xml = """<report xmlns="urn:example">
          <results>
            <result id="1"><host>192.0.2.1</host><port>22-25/tcp</port>
              <nvt oid="oid-1"><name>N</name></nvt><description>note</description></result>
            <result id="2"><host>192.0.2.2</host><port>notaport</port>
              <cvss_base>7.1</cvss_base></result>
          </results>
        </report>"""
        findings = import_gvm_xml(xml)
        self.assertEqual([item.target for item in findings],
                         ["192.0.2.1:22-25/tcp", "192.0.2.2"])
        self.assertEqual([item.severity for item in findings], ["unknown", "high"])
        self.assertEqual([item.raw_ref for item in findings],
                         ["gvm:results[0]", "gvm:results[1]"])

    def test_nessus_nested_reports_protocol_and_ignored_policies(self):
        xml = """<NessusClientData_v2>
          <Policy><Password>secret-policy</Password></Policy>
          <Report name="r"><wrapper>
            <ReportHost><HostProperties><tag name="host-ip">192.0.2.3</tag></HostProperties>
              <ReportItem port="443" protocol="tcp" severity="5" pluginID="1">
                <risk_factor>Medium</risk_factor><description>password: hunter2</description>
              </ReportItem>
            </ReportHost>
          </wrapper></Report>
        </NessusClientData_v2>"""
        finding = vi.import_nessus(xml)[0]
        self.assertEqual(finding.target, "192.0.2.3:443/tcp")
        self.assertEqual(finding.severity, "medium")  # risk_factor beats invalid level 5
        self.assertEqual(finding.evidence, "password=[REDACTED]")
        self.assertNotIn("secret-policy", finding.evidence)


class DispatchEdgeTests(unittest.TestCase):
    def test_format_validation_and_finding_passthrough(self):
        finding = normalize({"tool": "m", "id": "i", "severity": "low",
                             "target": "h", "evidence": "e", "raw_ref": "r"}, fmt="finding")[0]
        self.assertEqual(normalize(finding), [finding])
        self.assertEqual(normalize([finding, finding.to_dict()]), [finding, finding])
        with self.assertRaises(VulnImportError):
            normalize(finding, fmt="unknown")
        with self.assertRaises(VulnImportError):
            normalize({"unrelated": 1})
        with self.assertRaises(VulnImportError):
            normalize("plain text")
        with self.assertRaises(VulnImportError):
            normalize(b"[1,2]")  # JSON array is not a SARIF document

    def test_uppercase_format_is_accepted(self):
        document = {"version": "2.1.0", "runs": []}
        with self.assertRaises(VulnImportError):
            normalize(document, fmt="SARIF")


if __name__ == "__main__":
    unittest.main()
