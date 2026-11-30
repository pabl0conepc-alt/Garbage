"""Synthetic tests for ``garbage_intel.sarif_code`` (stdlib only)."""

import tempfile
import unittest
from pathlib import Path

from garbage_intel.errors import ValidationError
from garbage_intel.sarif_code import (
    CWE_CATALOG,
    extract_regions,
    map_cwe,
    validate_sarif,
)


def document(results, *, version="2.1.0", tool="Analisador"):
    return {
        "version": version,
        "runs": [{"tool": {"driver": {"name": tool}}, "results": results}],
    }


def finding(uri, **region):
    return {
        "ruleId": "regra-teste",
        "level": "warning",
        "message": {"text": "achado sintético"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": region,
                }
            }
        ],
    }


class ValidateSarifTests(unittest.TestCase):
    def test_accepts_minimal_document(self):
        summary = validate_sarif(document([]))
        self.assertEqual(summary["version"], "2.1.0")
        self.assertEqual(summary["run_count"], 1)
        self.assertEqual(summary["result_count"], 0)
        self.assertEqual(summary["runs"][0]["tool"], "Analisador")
        self.assertEqual(summary["runs"][0]["results"], [])

    def test_normalises_results_and_counts_multiple_runs(self):
        data = document([finding("src/app.js", startLine=1)])
        data["runs"].append(
            {
                "tool": {"driver": {"name": "Outro"}},
                "results": [{"ruleId": "x"}, {"message": {"text": "y"}}],
            }
        )
        summary = validate_sarif(data)
        self.assertEqual(summary["run_count"], 2)
        self.assertEqual(summary["result_count"], 3)
        self.assertEqual(summary["runs"][1]["results"][0]["level"], "warning")
        self.assertEqual(summary["runs"][1]["results"][1]["message"], "y")

    def test_accepts_2_0_0(self):
        self.assertEqual(
            validate_sarif(document([], version="2.0.0"))["version"], "2.0.0"
        )

    def test_rejects_missing_or_unsupported_version(self):
        for version in (None, 2.1, "1.0.0", "3.0.0", ""):
            with self.subTest(version=version):
                with self.assertRaises(ValidationError):
                    validate_sarif(document([], version=version))

    def test_rejects_non_object_document(self):
        for data in (None, [], "sarif"):
            with self.subTest(data=data):
                with self.assertRaises(ValidationError):
                    validate_sarif(data)

    def test_rejects_bad_runs(self):
        with self.assertRaises(ValidationError):
            validate_sarif({"version": "2.1.0"})
        with self.assertRaises(ValidationError):
            validate_sarif({"version": "2.1.0", "runs": []})
        with self.assertRaises(ValidationError):
            validate_sarif({"version": "2.1.0", "runs": [42]})

    def test_requires_driver_name_and_results_list(self):
        base = {"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]}
        with self.assertRaisesRegex(ValidationError, "driver.name"):
            validate_sarif(base)
        base["runs"][0]["tool"]["driver"]["name"] = "  "
        with self.assertRaisesRegex(ValidationError, "driver.name"):
            validate_sarif(base)
        base["runs"][0]["tool"]["driver"]["name"] = "Ok"
        with self.assertRaisesRegex(ValidationError, "results"):
            validate_sarif(base)
        base["runs"][0]["results"] = []
        self.assertEqual(validate_sarif(base)["result_count"], 0)

    def test_rejects_malformed_results(self):
        for results in ([None], [{"ruleId": 7}], [{"message": "texto"}]):
            with self.subTest(results=results):
                with self.assertRaises(ValidationError):
                    validate_sarif(document(results))

    def test_rejects_non_string_message_text(self):
        with self.assertRaisesRegex(ValidationError, "message.text"):
            validate_sarif(document([{"ruleId": "x", "message": {"text": 42}}]))


class ExtractRegionsTests(unittest.TestCase):
    def setUp(self):
        self.root_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.root_dir.cleanup)
        self.root = Path(self.root_dir.name)
        (self.root / "src").mkdir()
        self.source = self.root / "src" / "app.js"
        self.source.write_text(
            "const a = 1;\nconst b = 2;\nconst c = 3;\nconst d = 4;\n",
            encoding="utf-8",
        )
        (self.root / "secret.txt").write_text("segredo interno", encoding="utf-8")

        self.outside_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.outside_dir.cleanup)
        self.outside = Path(self.outside_dir.name) / "secret.txt"
        self.outside.write_text("segredo externo", encoding="utf-8")
        (self.root / "link.js").symlink_to(self.outside)

    def test_reads_bounded_excerpt_from_local_file(self):
        entry = extract_regions(
            document(
                [finding("src/app.js", startLine=2, endLine=3, startColumn=1)]
            ),
            self.root,
        )
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["source"], "file")
        self.assertEqual(entry[0]["path"], "src/app.js")
        self.assertEqual(entry[0]["rule_id"], "regra-teste")
        self.assertEqual(entry[0]["start_line"], 2)
        self.assertEqual(entry[0]["end_line"], 3)
        self.assertEqual(entry[0]["start_column"], 1)
        self.assertEqual(entry[0]["text"], "const b = 2;\nconst c = 3;")
        self.assertEqual([row["number"] for row in entry[0]["lines"]], [2, 3])
        self.assertFalse(entry[0]["truncated"])

    def test_absolute_path_inside_root_is_allowed(self):
        for uri in (str(self.source), self.source.as_uri()):
            with self.subTest(uri=uri):
                entry = extract_regions(
                    document([finding(uri, startLine=1)]), self.root
                )
                self.assertEqual(len(entry), 1)
                self.assertEqual(entry[0]["source"], "file")

    def test_rejects_traversal_and_absolute_or_remote_paths(self):
        uris = [
            "../secret.txt",
            "src/../secret.txt",
            "src/%2e%2e/secret.txt",
            "%252e%252e/secret.txt",
            str(self.outside),
            self.outside.as_uri(),
            "https://example.org/app.js",
            "C:\\secret.txt",
            "//servidor/compartilhado/app.js",
            "link.js",
        ]
        data = document([finding(uri, startLine=1) for uri in uris])
        self.assertEqual(extract_regions(data, self.root), [])

    def test_falls_back_to_embedded_snippet(self):
        region = {
            "startLine": 7,
            "snippet": {"text": "codigo embedado"},
        }
        data = document([finding("inexistente.js", **region)])
        entry = extract_regions(data, self.root)
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["source"], "sarif")
        self.assertEqual(entry[0]["path"], "")
        self.assertEqual(entry[0]["text"], "codigo embedado")
        self.assertEqual(entry[0]["lines"], [])

    def test_limits_lines_and_characters(self):
        data = document([finding("src/app.js", startLine=1, endLine=4)])
        entry = extract_regions(
            data, self.root, max_lines=1, max_line_chars=4
        )
        self.assertEqual(len(entry), 1)
        self.assertEqual(len(entry[0]["lines"]), 1)
        self.assertEqual(entry[0]["lines"][0]["text"], "cons")
        self.assertTrue(entry[0]["lines"][0]["truncated"])
        self.assertTrue(entry[0]["truncated"])

    def test_end_line_without_start_line_is_bounded(self):
        data = document([finding("src/app.js", endLine=4)])
        entry = extract_regions(data, self.root, max_lines=1)
        self.assertEqual(len(entry), 1)
        self.assertEqual([row["number"] for row in entry[0]["lines"]], [1])
        self.assertTrue(entry[0]["truncated"])

    def test_limits_number_of_regions(self):
        data = document(
            [finding("src/app.js", startLine=1) for _ in range(5)]
        )
        self.assertEqual(len(extract_regions(data, self.root, max_regions=2)), 2)

    def test_skips_results_without_locations_and_overlong_files(self):
        data = document([{"ruleId": "sem-localizacao"}])
        self.assertEqual(extract_regions(data, self.root), [])
        overlong = self.root / "grande.js"
        overlong.write_text("x" * 5000, encoding="utf-8")
        data = document([finding("grande.js", startLine=1)])
        self.assertEqual(
            extract_regions(data, self.root, max_file_bytes=100), []
        )

    def test_never_modifies_source_files(self):
        before = self.source.read_bytes()
        stamp = self.source.stat().st_mtime_ns
        listing = sorted(path.name for path in self.root.iterdir())
        extract_regions(
            document([finding("src/app.js", startLine=1, endLine=4)]),
            self.root,
        )
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(self.source.stat().st_mtime_ns, stamp)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), listing)

    def test_rejects_invalid_inputs(self):
        with self.assertRaises(ValidationError):
            extract_regions(None, self.root)
        with self.assertRaises(ValidationError):
            extract_regions(document([]), self.root / "inexistente")


class MapCweTests(unittest.TestCase):
    def test_known_ids_have_description_and_category(self):
        mapped = map_cwe(["CWE-79", "CWE-89", "CWE-502", 787])
        self.assertEqual([item["id"] for item in mapped],
                         ["CWE-79", "CWE-89", "CWE-502", "CWE-787"])
        for item in mapped:
            self.assertTrue(item["known"])
            self.assertTrue(item["description"])
            self.assertTrue(item["category"])
        self.assertEqual(mapped[0]["category"], "Injection")
        self.assertEqual(mapped[2]["category"], "Deserialization")
        self.assertEqual(mapped[3]["category"], "Memory Safety")

    def test_normalises_case_padding_labels_and_duplicates(self):
        mapped = map_cwe(["cwe-0079: XSS", "CWE-79", 79, "CWE 89"])
        self.assertEqual([item["id"] for item in mapped], ["CWE-79", "CWE-89"])

    def test_unknown_and_invalid_values(self):
        mapped = map_cwe(["CWE-999999", "sem cwe", "CVE-2021-44228", None, True])
        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["id"], "CWE-999999")
        self.assertFalse(mapped[0]["known"])
        self.assertEqual(mapped[0]["category"], "Unmapped")
        self.assertEqual(mapped[0]["description"], "Unknown CWE identifier")

    def test_single_value_and_empty_input(self):
        self.assertEqual(map_cwe("CWE-79")[0]["id"], "CWE-79")
        self.assertEqual(map_cwe(None), [])
        self.assertEqual(map_cwe([]), [])

    def test_catalog_is_local_and_populated(self):
        self.assertGreater(len(CWE_CATALOG), 50)
        for number, (description, category) in CWE_CATALOG.items():
            self.assertIsInstance(number, int)
            self.assertTrue(description and category)


if __name__ == "__main__":
    unittest.main()
