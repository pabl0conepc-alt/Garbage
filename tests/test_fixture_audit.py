"""G-1045: local, read-only audit of test fixtures for real-looking data."""

import gzip
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from garbage_intel.fixture_audit import (
    DEFAULT_FIXTURES,
    format_findings,
    is_valid_cnpj,
    is_valid_cpf,
    scan_file,
    scan_paths,
)

# A valid CPF that is *not* on the documented synthetic allow-list. The
# scanner must flag it: using the better-known 123.456.789-09 here would test
# the wrong thing, because that number is itself a synthetic teaching example.
CPF = "135.792.468-28"
CNNJ_INVALID = "123.456.789-00"
CNPJ_SYNTHETIC = "00.000.000/0001-91"
# Valid check digits, obviously patterned, but not on the documented
# allow-list: a shareable fixture containing it must still be flagged.
CNPJ_VALID_NOT_ALLOWLISTED = "11.222.333/0001-81"
AWS_KEY = "AKIA" + "A" * 16


class DocumentCheckDigitTests(unittest.TestCase):
    def test_check_digits(self):
        self.assertTrue(is_valid_cpf(CPF))
        self.assertTrue(is_valid_cpf("12345678909"))
        self.assertFalse(is_valid_cpf("123.456.789-00"))
        self.assertFalse(is_valid_cpf("11111111111"))
        self.assertTrue(is_valid_cnpj(CNPJ_SYNTHETIC))
        self.assertFalse(is_valid_cnpj(CNNJ_INVALID))


class FixtureAuditTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def write(self, name, content):
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_flags_labelled_valid_document_and_live_credential(self):
        path = self.write("sample.json", f'{{"cpf": "{CPF}", "note": "placeholder"}}\n{AWS_KEY}\n')
        findings = scan_file(path)
        self.assertEqual([item.kind for item in findings], ["valid-looking cpf", "possible live credential"])
        self.assertEqual([item.line for item in findings], [1, 2])
        # The suspicious value is never echoed into a report or log.
        self.assertNotIn("135.792.468", format_findings(findings))
        self.assertNotIn(AWS_KEY, format_findings(findings))

    def test_flags_valid_looking_cnpj_not_on_the_allow_list(self):
        # A synthetic CNPJ with valid check digits that is not on the allow-list
        # must be reported if somebody copies it into a shareable fixture.
        path = self.write("company.json", f'{{"cnpj": "{CNPJ_VALID_NOT_ALLOWLISTED}"}}\n')
        self.assertEqual(
            [item.kind for item in scan_file(path)], ["valid-looking cnpj"]
        )
        self.assertNotIn("11.222.333", format_findings(scan_file(path)))

    def test_ignores_synthetic_and_invalid_documents(self):
        path = self.write(
            "synthetic.json",
            f'{{"cpf": "111.444.777-35", "cnpj": "{CNPJ_SYNTHETIC}"}}\n'
            f'{{"cpf": "123.456.789-09"}}\n'  # documented synthetic teaching example
            f'{{"cpf": "{CNNJ_INVALID}"}}\n',
        )
        self.assertEqual(scan_file(path), [])

    def test_scans_gzip_text_and_skips_binary_and_oversized_files(self):
        gzip_path = self.root / "sample.json.gz"
        gzip_path.write_bytes(gzip.compress(f'{{"cpf": "{CPF}"}}'.encode("utf-8")))
        (self.root / "blob.der").write_bytes(b"\x00\xff\xfe" + AWS_KEY.encode())
        self.assertEqual([item.kind for item in scan_paths([self.root])], ["valid-looking cpf"])

    def test_gzip_bomb_is_read_with_a_bounded_allocation(self):
        payload = gzip.compress(b"a" * (32 * 1024 * 1024), compresslevel=9)
        path = self.root / "bomb.json.gz"
        path.write_bytes(payload)
        tracemalloc.start()
        try:
            findings = scan_file(path)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(findings, [])
        self.assertLess(peak, 40 * 1024 * 1024)  # old code expanded the whole 32 MiB

    def test_corrupt_gzip_is_skipped_instead_of_crashing(self):
        data = bytearray(gzip.compress(b'{"cpf": "123.456.789-09"}' * 50))
        data[10] ^= 0xFF  # corrupt the deflate stream (zlib.error, not BadGzipFile)
        path = self.root / "corrupt.json.gz"
        path.write_bytes(data)
        self.assertEqual(scan_file(path), [])

    def test_current_repository_fixtures_are_clean(self):
        # scan_paths() returns [] for a missing or empty directory, so the
        # guard is meaningless unless it first proves there are fixtures.
        files = [item for item in DEFAULT_FIXTURES.rglob("*") if item.is_file()]
        self.assertTrue(files, "the fixture directory must contain fixtures")
        self.assertEqual(scan_paths([DEFAULT_FIXTURES]), [])


if __name__ == "__main__":
    unittest.main()
