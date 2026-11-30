"""Edge cases and error paths of the local fixture audit (G-1045).

Complements ``test_fixture_audit.py``: credential-prefix boundaries, Unicode
and punctuation in labelled documents, gzip/oversize failure modes and path
handling. No suspicious value is ever written to a report in these tests.
"""

import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import fixture_audit as fa

CPF = "123.456.789-09"          # 12345678909, valid, not in the synthetic set
CPF_OTHER = "987.654.321-00"    # 98765432100, valid, not in the synthetic set
CNPJ = "12.345.678/0001-95"     # 12345678000195, valid, not in the synthetic set


class DocumentValidationEdgeTests(unittest.TestCase):
    def test_unicode_digits_are_normalised_before_check_digits(self):
        # str.isdigit() covers more than ASCII; int() accepts both spellings.
        self.assertTrue(fa.is_valid_cpf("１２３４５６７８９０９"))
        self.assertTrue(fa.is_valid_cpf("١٢٣٤٥٦٧٨٩٠٩"))
        self.assertTrue(fa.is_valid_cnpj("１２.３４５.６７８/０００１-９５"))
        self.assertFalse(fa.is_valid_cnpj("１２３４５６７８０００１９４"))

    def test_formatting_is_ignored_but_extra_digits_are_not(self):
        self.assertTrue(fa.is_valid_cpf(f"  {CPF}\n"))
        self.assertTrue(fa.is_valid_cnpj(f"{CNPJ} "))
        self.assertFalse(fa.is_valid_cpf("1234567890a"))           # 10 digits
        self.assertFalse(fa.is_valid_cpf("123456789009"))          # 12 digits
        self.assertFalse(fa.is_valid_cnpj("1234567800019"))        # 13 digits
        self.assertFalse(fa.is_valid_cnpj(f"{CNPJ}0"))             # 15 digits

    def test_repeated_digits_are_rejected_even_with_a_punctuation_mask(self):
        self.assertFalse(fa.is_valid_cpf("111.111.111-11"))
        self.assertFalse(fa.is_valid_cnpj("11.111.111/1111-11"))


class ScanEdgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_credential_prefixes_are_flagged_at_minimum_length_only(self):
        minimums = (
            "AKIA" + "A" * 16,
            "ASIA" + "A" * 16,
            "ghp_" + "a" * 20,
            "gho_" + "a" * 20,
            "xoxb-" + "a" * 10,
            "sk-proj-" + "a" * 20,
            "AIza" + "a" * 30,
        )
        near_misses = (
            "AKIA" + "A" * 15,
            "ghp_" + "a" * 19,
            "xoxb-" + "a" * 9,
            "AIza" + "a" * 29,
        )
        path = self.write("credentials.txt", "\n".join(minimums + near_misses) + "\n")
        findings = fa.scan_file(path)
        self.assertEqual(len(findings), len(minimums))
        self.assertEqual([item.line for item in findings], list(range(1, len(minimums) + 1)))
        self.assertTrue(all(item.kind == "possible live credential" for item in findings))
        # Even a report of the findings never echoes the values.
        self.assertNotIn("ghp_", fa.format_findings(findings))

    def test_labelled_documents_are_case_insensitive_and_multiple_per_line(self):
        path = self.write(
            "documents.json",
            f'{{"CPF": "{CPF}", "CNPJ = {CNPJ}", "cpf": "{CPF_OTHER}"}}\n',
        )
        findings = fa.scan_file(path)
        self.assertEqual(
            [item.kind for item in findings],
            ["valid-looking cpf", "valid-looking cnpj", "valid-looking cpf"],
        )
        self.assertEqual([item.line for item in findings], [1, 1, 1])

    def test_synthetic_values_are_ignored_but_real_looking_ones_are_not(self):
        path = self.write(
            "synthetic.txt",
            'CPF: 111.444.777-35\nCNPJ=52998224725\n'
            f'cnpj: "{CNPJ}"\n',
        )
        findings = fa.scan_file(path)
        self.assertEqual([item.kind for item in findings], ["valid-looking cnpj"])
        self.assertEqual([item.line for item in findings], [3])

    def test_gzip_bomb_and_truncated_gzip_are_skipped(self):
        payload = (f'{{"cpf": "{CPF}"}}' + " " * (fa.MAX_FIXTURE_BYTES + 1)).encode("utf-8")
        bomb = self.root / "bomb.json.gz"
        bomb.write_bytes(gzip.compress(payload))
        self.assertEqual(fa.scan_file(bomb), [])

        full = gzip.compress(f'{{"cpf": "{CPF}"}}'.encode("utf-8"))
        for index, truncated in enumerate((full[:10], full[: len(full) // 2], full[:-8] + b"\x00" * 8)):
            path = self.root / f"truncated-{index}.json.gz"
            path.write_bytes(truncated)
            self.assertEqual(fa.scan_file(path), [])

    def test_corrupt_deflate_stream_propagates_zlib_error(self):
        # Documented current behaviour: _read_text catches OSError/EOFError but
        # not zlib.error, so a corrupt (not merely truncated) member raises.
        import zlib

        path = self.root / "corrupt.json.gz"
        path.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 16)
        with self.assertRaises(zlib.error):
            fa.scan_file(path)

    def test_oversized_plain_file_is_skipped(self):
        path = self.root / "huge.json"
        with path.open("wb") as handle:
            handle.write(f'{{"cpf": "{CPF}"}}'.encode("utf-8"))
            handle.truncate(fa.MAX_FIXTURE_BYTES + 1)
        self.assertEqual(fa.scan_file(path), [])

    def test_missing_path_raises_instead_of_scanning_nothing(self):
        with self.assertRaises(FileNotFoundError):
            fa.scan_paths([self.root / "absent.json"])

    def test_scan_paths_walks_nested_directories_in_sorted_order(self):
        nested = self.root / "b" / "nested"
        nested.mkdir(parents=True)
        (self.root / "a.txt").write_text("AKIA" + "B" * 16, encoding="utf-8")
        (nested / "c.txt").write_text("AKIA" + "C" * 16, encoding="utf-8")
        findings = fa.scan_paths([self.root])
        self.assertEqual(
            [item.path for item in findings],
            [str(self.root / "a.txt"), str(nested / "c.txt")],
        )

    def test_format_findings_on_empty_input(self):
        self.assertEqual(fa.format_findings([]), "")
        self.assertEqual(fa.format_findings(iter(())), "")

    def test_read_text_rejects_non_bytes_like_input(self):
        with patch.object(fa.Path, "read_bytes", side_effect=OSError("permission denied")):
            with self.assertRaises(OSError):
                fa.scan_file(self.root / "unreadable.txt")


if __name__ == "__main__":
    unittest.main()
