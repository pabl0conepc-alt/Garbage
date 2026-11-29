"""Fixture hygiene checker: bounded gzip, fewer false positives, more formats.

The checks stay local and read-only: no fixture value is ever printed in a
report and no identity or network lookup is involved.
"""

from __future__ import annotations

import gzip
import importlib.util
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from garbage_intel import fixture_audit
from garbage_intel.fixture_audit import (
    DEFAULT_FIXTURES,
    MAX_EXPANDED_BYTES,
    MAX_FIXTURE_BYTES,
    format_findings,
    format_report,
    format_summary,
    is_valid_cnpj,
    is_valid_cpf,
    scan_file,
    scan_paths,
    summarize_findings,
)

CPF = "123.456.789-09"  # valid check digits, deliberately not allowlisted
AWS_KEY = "AKIA" + "A" * 16
REPO_ROOT = Path(__file__).resolve().parent.parent


class DocumentCheckDigitTests(unittest.TestCase):
    def test_cpf_check_digits(self):
        self.assertTrue(is_valid_cpf(CPF))
        self.assertTrue(is_valid_cpf("12345678909"))
        self.assertFalse(is_valid_cpf("123.456.789-00"))
        self.assertFalse(is_valid_cpf("11111111111"))

    def test_cnpj_check_digits(self):
        self.assertTrue(is_valid_cnpj("00.000.000/0001-91"))
        self.assertTrue(is_valid_cnpj("11.444.777/0001-61"))
        self.assertFalse(is_valid_cnpj("123.456.789-00"))


class FixtureAuditTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def write(self, name, content):
        path = self.root / name
        if isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        else:
            path.write_bytes(content)
        return path

    def test_bounded_gzip_expansion(self):
        """A small compressed file must not be able to expand without a cap."""
        bomb = f'{{"cpf": "{CPF}"}}\n'.encode() + b"x" * (MAX_EXPANDED_BYTES + 4096)
        path = self.write("bomb.json.gz", gzip.compress(bomb))
        self.assertLess(path.stat().st_size, MAX_FIXTURE_BYTES)
        # Without the cap the labelled CPF would be found; with it the whole
        # oversized member is skipped instead of being expanded in memory.
        self.assertEqual(scan_file(path), [])

    def test_gzip_within_limit_is_still_scanned(self):
        path = self.write("small.json.gz", gzip.compress(f'{{"cpf": "{CPF}"}}'.encode()))
        self.assertEqual([item.kind for item in scan_file(path)], ["valid-looking cpf"])

    def test_concatenated_gzip_members_share_one_budget(self):
        first = b'{"cpf": "' + CPF.encode() + b'"}\n'
        member = gzip.compress(b"x" * (MAX_EXPANDED_BYTES // 2))
        path = self.write("members.gz", gzip.compress(first) + member + member)
        self.assertEqual(scan_file(path), [])

    def test_malformed_gzip_is_skipped(self):
        path = self.write("broken.json.gz", gzip.compress(f'{{"cpf": "{CPF}"}}'.encode())[:-5])
        self.assertEqual(scan_file(path), [])

    def test_binary_and_oversized_files_are_skipped(self):
        self.write("ascii-binary.bin", b"\x00" + f'{{"cpf": "{CPF}"}}'.encode())
        self.write("utf8-binary.bin", b"\xff" + f'{{"cpf": "{CPF}"}}'.encode())
        self.write("huge.json", b"x" * MAX_FIXTURE_BYTES + f'{{"cpf": "{CPF}"}}'.encode())
        self.assertEqual(scan_paths([self.root]), [])

    def test_placeholder_credentials_are_not_reported(self):
        path = self.write(
            "placeholders.txt",
            "\n".join(
                [
                    "AKIAIOSFODNN7EXAMPLE",
                    "ghp_" + "x" * 36,
                    "xoxb-000000000000-0000000000000-" + "x" * 24,
                    "sk-ant-" + "0" * 24,
                    "my_github_pat_" + "a" * 40,
                    "prefixAKIA" + "A" * 16 + "suffix",
                ]
            ),
        )
        self.assertEqual(scan_file(path), [])

    def test_document_false_positives_are_not_reported(self):
        path = self.write(
            "documents.json",
            "\n".join(
                [
                    f'"meucpf": "{CPF}"',
                    '{"cpf": "123.***.789-09"}',
                    '{"cnpj": "12345678901234567890"}',
                    f'{{"cpf": "{CPF}notanumber"}}',
                    '{"cpf": "111.444.777-35", "cnpj": "00.000.000/0001-91"}',
                ]
            ),
        )
        self.assertEqual(scan_file(path), [])

    def test_additional_credential_formats_are_reported_without_values(self):
        samples = [
            ("aws secret key", 'aws_secret_access_key = "' + "a" * 40 + '"'),
            ("github token", "github_pat_11ABCDEFG0abcdefghijklmnopqrstuvwxyz"),
            ("gitlab token", "glpat-" + "a" * 20),
            ("slack token", "xapp-1-" + "A" * 24),
            ("stripe key", "sk_live_" + "a" * 24),
            ("llm api key", "sk-proj-" + "a" * 24),
            ("google api key", "AIza" + "a" * 35),
            ("google oauth token", "ya29." + "a" * 30),
            ("npm token", "npm_" + "a" * 36),
            ("digitalocean token", "dop_v1_" + "a" * 64),
            ("sendgrid key", "SG." + "a" * 22 + "." + "b" * 43),
            ("private key block", "-----BEGIN RSA PRIVATE KEY-----"),
            ("jwt token", "eyJhbGciOi." + "a" * 20 + "." + "b" * 30),
        ]
        for label, value in samples:
            with self.subTest(label=label):
                path = self.write(f"{label.replace(' ', '-')}.txt", value)
                findings = scan_file(path)
                self.assertEqual([item.kind for item in findings], ["possible live credential"])
                self.assertEqual([item.detail for item in findings], [label])
                self.assertNotIn(value, format_report(findings))

    def test_report_counts_by_type(self):
        path = self.write(
            "mixed.json",
            f'{{"cpf": "{CPF}", "cnpj": "00.000.000/0001-91"}}\n'
            f'{{"cpf": "{CPF}"}}\n{AWS_KEY}\nglpat-{"a" * 20}\n',
        )
        findings = scan_file(path)
        self.assertEqual(
            summarize_findings(findings),
            {
                "valid-looking cpf": 2,
                "possible live credential (aws access key)": 1,
                "possible live credential (gitlab token)": 1,
            },
        )
        report = format_report(findings)
        self.assertIn("valid-looking cpf: 2", report)
        self.assertIn("possible live credential (aws access key): 1", report)
        self.assertIn("By type:", report)
        self.assertNotIn(CPF, report)
        self.assertNotIn(AWS_KEY, report)
        self.assertNotIn("glpat-", report)
        self.assertEqual(len(format_findings(findings).splitlines()), len(findings))
        self.assertEqual(format_summary([]), "By type: none")

    def test_current_repository_fixtures_are_clean(self):
        self.assertEqual(scan_paths([DEFAULT_FIXTURES]), [])


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        spec = importlib.util.spec_from_file_location(
            "check_fixtures", REPO_ROOT / "tools" / "check_fixtures.py"
        )
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def tearDown(self):
        self.directory.cleanup()

    def run_cli(self, *paths):
        argv = sys.argv
        sys.argv = ["check_fixtures.py", *(str(path) for path in paths)]
        output = io.StringIO()
        try:
            with redirect_stdout(output):
                code = self.module.main()
        finally:
            sys.argv = argv
        return code, output.getvalue()

    def test_cli_reports_counts_and_hides_values(self):
        path = self.root / "sample.json"
        path.write_text(f'{{"cpf": "{CPF}"}}\n{AWS_KEY}\n', encoding="utf-8")
        code, output = self.run_cli(path)
        self.assertEqual(code, 1)
        self.assertIn("valid-looking cpf: 1", output)
        self.assertIn("possible live credential (aws access key): 1", output)
        self.assertNotIn(CPF, output)
        self.assertNotIn(AWS_KEY, output)

    def test_cli_clean_exit(self):
        code, output = self.run_cli(self.root)
        self.assertEqual(code, 0)
        self.assertIn("No suspicious fixture content", output)
        self.assertIn("By type: none", output)


if __name__ == "__main__":
    unittest.main()
