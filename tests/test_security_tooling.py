"""Local security scan of the repository: rules, redaction and CLI."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("security_scan", ROOT / "tools" / "security_scan.py")
security_scan = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(security_scan)

# Built at runtime so this test file itself contains no plaintext credential.
AWS_KEY = "AKIA" + "A" * 16
GITHUB_TOKEN = "ghp_" + "B" * 24
PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----"
SECRET_VALUE = "Sup3r" + "SecretValue12345"


class ScanRuleTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)

    def tearDown(self):
        self._temp.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def rules(self, path):
        return [item.rule for item in security_scan.scan_file(path)]

    def test_credentials_are_flagged_without_echoing_values(self):
        path = self.write("secrets.env", f"token_value = {AWS_KEY}\n{GITHUB_TOKEN}\n{PRIVATE_KEY}\n")
        findings = security_scan.scan_file(path)
        self.assertEqual([item.rule for item in findings], ["SECRET_001", "SECRET_001", "SECRET_002"])
        self.assertEqual([item.line for item in findings], [1, 2, 3])
        self.assertTrue(all(item.severity == "HIGH" for item in findings))
        report = security_scan.format_findings(findings)
        self.assertIn("secrets.env:2:", report)
        for value in (AWS_KEY, GITHUB_TOKEN, PRIVATE_KEY):
            self.assertNotIn(value, report)
            self.assertNotIn(value, json.dumps([item._asdict() for item in findings]))

    def test_hardcoded_secret_literal_is_reported_but_placeholder_is_not(self):
        path = self.write("settings.py", "api_key = " + repr(SECRET_VALUE) + '\npassword = "changeme"\n')
        findings = security_scan.scan_file(path)
        self.assertEqual([item.rule for item in findings], ["SECRET_003"])
        self.assertEqual(findings[0].severity, "MEDIUM")
        self.assertNotIn(SECRET_VALUE, security_scan.format_findings(findings))

    def test_xml_parser_without_guard_and_with_entity_resolution(self):
        unsafe = self.write("unsafe.py", "import xml.etree.ElementTree as ET\nresult = ET.parse(source)\n")
        self.assertEqual(self.rules(unsafe), ["XXE_001"])
        self.assertEqual(security_scan.scan_file(unsafe)[0].severity, "HIGH")

        guarded = self.write(
            "guarded.py",
            "import xml.etree.ElementTree as ET\n"
            "_DTD = re.compile(r'<!DOCTYPE')\n"
            "if _DTD.search(raw):\n"
            "    raise ValueError\n"
            "result = ET.parse(source)\n",
        )
        self.assertEqual(self.rules(guarded), [])

        enabled = self.write(
            "entities.py",
            "import lxml.etree as etree\n"
            "_DTD = object()\n"
            "parser = etree.XMLParser(resolve_entities=True)\n"
            "root = etree.fromstring(body, parser)\n",
        )
        self.assertIn("XXE_002", self.rules(enabled))

    def test_eval_and_exec_severity_depends_on_external_data(self):
        path = self.write("execute.py", "def run(payload):\n    return eval(payload)\nflag = exec('x=1')\n")
        findings = security_scan.scan_file(path)
        self.assertEqual([item.rule for item in findings], ["EVAL_001", "EVAL_002"])
        self.assertEqual([item.severity for item in findings], ["HIGH", "MEDIUM"])
        self.assertEqual([item.line for item in findings], [2, 3])

    def test_inner_html_sink_severity_depends_on_external_data(self):
        path = self.write(
            "view.js",
            "function show(response) { el.innerHTML = response.text; }\n"
            "node.innerHTML = '<b>ok</b>';\n",
        )
        findings = security_scan.scan_file(path)
        self.assertEqual([item.rule for item in findings], ["EVAL_001", "EVAL_002"])
        self.assertEqual([item.severity for item in findings], ["HIGH", "MEDIUM"])

    def test_paths_from_external_data_and_literal_parent_segment(self):
        risky = self.write(
            "risky.py", "import os\nname = request.args['file']\np = os.path.join(root, name)\n"
        )
        findings = security_scan.scan_file(risky)
        self.assertEqual([item.rule for item in findings], ["PATH_001"])
        self.assertEqual(findings[0].severity, "HIGH")

        guarded = self.write(
            "guarded_path.py",
            "import os\nfrom werkzeug.utils import secure_filename\n"
            "name = secure_filename(request.args['file'])\np = os.path.join(root, name)\n",
        )
        findings = security_scan.scan_file(guarded)
        self.assertEqual([item.rule for item in findings], ["PATH_001"])
        self.assertEqual(findings[0].severity, "MEDIUM")

        literal = self.write("literal.py", "import os\np = os.path.join(root, '../secret')\n")
        self.assertEqual(self.rules(literal), ["PATH_002"])

    def test_network_modules_need_guard_unless_local_only_or_via_net(self):
        raw = self.write("fetcher.py", "from urllib.request import urlopen\ndef get(url):\n    return urlopen(url).read()\n")
        findings = security_scan.scan_file(raw)
        self.assertEqual([item.rule for item in findings], ["GUARD_001"])
        self.assertEqual(findings[0].severity, "HIGH")

        guarded = self.write(
            "guarded_fetch.py",
            "from urllib.request import urlopen\nfrom .offline_guard import assert_network_allowed\n"
            "def get(url):\n    assert_network_allowed('guarded_fetch')\n    return urlopen(url).read()\n",
        )
        self.assertEqual(self.rules(guarded), [])

        local = self.write(
            "local.py",
            "import socket\nconn = socket.create_connection(('127.0.0.1', 3310))\n",
        )
        self.assertEqual(self.rules(local), [])

        shared = self.write("shared.py", "from . import net\nresult = net.fetch(url)\n")
        self.assertEqual(self.rules(shared), [])

    def test_scan_paths_skips_binary_files_and_git_metadata(self):
        (self.root / ".git").mkdir()
        self.write(".git/config", AWS_KEY + "\n")
        (self.root / "blob.bin").write_bytes(b"\x00\xff\xfe")
        self.write("nested/sample.py", "return eval(payload)\n")
        findings = security_scan.scan_paths([self.root])
        self.assertEqual([item.rule for item in findings], ["EVAL_001"])
        self.assertTrue(findings[0].path.endswith("sample.py"))


class ScanInterfaceTests(unittest.TestCase):
    def test_report_is_sorted_by_severity_and_uses_file_line(self):
        findings = [
            security_scan.Finding("LOW", "b.py", 3, "X", "low reason"),
            security_scan.Finding("HIGH", "a.py", 2, "Y", "high reason"),
            security_scan.Finding("MEDIUM", "a.py", 1, "Z", "medium reason"),
        ]
        lines = security_scan.format_findings(findings).splitlines()
        self.assertEqual(lines[0], "a.py:2: [HIGH] Y: high reason")
        self.assertEqual(lines[1], "a.py:1: [MEDIUM] Z: medium reason")
        self.assertEqual(lines[2], "b.py:3: [LOW] X: low reason")

    def test_repository_scan_runs_offline_and_produces_well_formed_findings(self):
        findings = security_scan.scan_repository(ROOT)
        for item in findings:
            self.assertIn(item.severity, security_scan.SEVERITY_RANK)
            self.assertGreater(item.line, 0)
            self.assertTrue(Path(item.path).exists())
            self.assertTrue(item.reason)
        # Formatting succeeds even when the repository is clean.
        self.assertIsInstance(security_scan.format_findings(findings), str)

    def test_cli_exit_codes_and_json_redaction(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "sample.py").write_text("value = eval(payload)\n", encoding="utf-8")
            script = ROOT / "tools" / "security_scan.py"

            flagged = subprocess.run(
                [sys.executable, str(script), str(root), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(flagged.returncode, 1, flagged.stderr)
            payload = json.loads(flagged.stdout)
            self.assertEqual([item["rule"] for item in payload], ["EVAL_001"])

            filtered = subprocess.run(
                [sys.executable, str(script), str(root), "--min-severity", "CRITICAL"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(filtered.returncode, 0, filtered.stderr)
            self.assertEqual(filtered.stdout.strip(), "No findings.")

            (root / "sample.py").write_text("value = 1 + 1\n", encoding="utf-8")
            clean = subprocess.run(
                [sys.executable, str(script), str(root)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)


if __name__ == "__main__":
    unittest.main()
