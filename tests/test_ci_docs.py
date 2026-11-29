import tempfile
import unittest
from pathlib import Path

from tools.check_test_count_docs import check, parse_current_count

ROOT = Path(__file__).resolve().parents[1]


class CurrentTestCountDocsTests(unittest.TestCase):
    def test_repository_documentation_is_consistent(self):
        problems = check([ROOT / "README.md", ROOT / "docs" / "TESTING.md"])
        self.assertEqual(problems, [])

    def test_parses_both_current_result_formats(self):
        self.assertEqual(
            parse_current_count("**505 tests run, OK (14 skipped)**"), (505, 14)
        )
        self.assertEqual(
            parse_current_count("**505 tests run: OK (14 skipped)**"), (505, 14)
        )

    def test_rejects_ambiguous_or_missing_claim(self):
        self.assertIsNone(parse_current_count("no claim here"))
        self.assertIsNone(
            parse_current_count(
                "**505 tests run, OK (14 skipped)** and **900 tests run, OK (0 skipped)**"
            )
        )

    def test_detects_divergence_between_documents(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "README.md"
            second = Path(temp_dir) / "TESTING.md"
            first.write_text("**505 tests run, OK (14 skipped)**", encoding="utf-8")
            second.write_text("**506 tests run, OK (14 skipped)**", encoding="utf-8")
            problems = check([first, second])
            self.assertTrue(any("divergence" in problem for problem in problems), problems)

    def test_detects_broken_arithmetic(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            doc = Path(temp_dir) / "TESTING.md"
            doc.write_text(
                "**505 tests run: OK (14 skipped)** - 490 executed and passed, 14 skipped",
                encoding="utf-8",
            )
            problems = check([doc])
            self.assertTrue(any("does not match" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
