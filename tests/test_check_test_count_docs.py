"""Regression tests for the documentation test-count guard.

The old guard accepted any number as long as README and TESTING agreed with
each other, so a suite of 3193 tests was documented as 1517 with exit 0.
These tests pin the guard to a measured baseline and to all three documents
that claim a current result.
"""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_test_count_docs", REPO_ROOT / "tools" / "check_test_count_docs.py"
)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)

# The measured baseline the guarded documents must claim. Only
# test_measured_baseline_covers_three_current_documents pins the literal
# numbers, so a new measurement is one edit there plus the guard constants.
RUN, SKIPPED = guard.MEASURED_RUN, guard.MEASURED_SKIPPED


def claim(run: int, skipped: int, passed: int | None = None) -> str:
    """Build a current-result claim in the form used by the guarded docs."""
    passed = run - skipped if passed is None else passed
    return (
        f"Result: **{run} tests run, OK ({skipped} skipped)** "
        f"— {passed} executed and passed.\n"
    )


class GuardBaselineTests(unittest.TestCase):
    def test_measured_baseline_covers_three_current_documents(self):
        self.assertEqual((guard.MEASURED_RUN, guard.MEASURED_SKIPPED), (5209, 34))
        self.assertEqual(
            {path.name for path in guard.DEFAULT_PATHS},
            {"README.md", "DEVELOPMENT_STATUS.md", "TESTING.md"},
        )
        self.assertEqual(len(guard.DEFAULT_PATHS), 3)

    def test_parse_claims(self):
        self.assertEqual(guard.parse_current_count(claim(RUN, SKIPPED)), (RUN, SKIPPED))
        self.assertEqual(
            guard.parse_current_count(f"**{RUN} tests run: OK ({SKIPPED} skipped)**"), (RUN, SKIPPED)
        )
        self.assertIsNone(guard.parse_current_count("no claim here"))
        self.assertIsNone(guard.parse_current_count(claim(RUN, SKIPPED) + claim(RUN, SKIPPED)))
        self.assertEqual(guard.parse_passed_count(claim(RUN, SKIPPED)), RUN - SKIPPED)
        self.assertIsNone(guard.parse_passed_count("no claim here"))


class GuardCheckTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_consistent_documents_pass(self):
        paths = [self.write(name, claim(RUN, SKIPPED)) for name in ("README.md", "STATUS.md", "TESTING.md")]
        self.assertEqual(guard.check(paths), [])

    def test_stale_but_mutually_agreeing_documents_fail(self):
        """The exact false positive: 1517 everywhere used to return exit 0."""
        paths = [self.write(name, claim(1517, 5)) for name in ("README.md", "STATUS.md", "TESTING.md")]
        problems = guard.check(paths)
        self.assertTrue(problems)
        self.assertTrue(all(f"expected {RUN} run / {SKIPPED} skipped" in problem for problem in problems))

    def test_override_moves_the_baseline(self):
        paths = [self.write(name, claim(3200, 6)) for name in ("README.md", "STATUS.md", "TESTING.md")]
        self.assertTrue(guard.check(paths))
        self.assertEqual(guard.check(paths, (3200, 6)), [])

    def test_divergence_between_documents_fails(self):
        paths = [
            self.write("README.md", claim(RUN, SKIPPED)),
            self.write("STATUS.md", claim(RUN, SKIPPED)),
            self.write("TESTING.md", claim(3300, 5)),
        ]
        problems = guard.check(paths)
        self.assertTrue(any("test count divergence" in problem for problem in problems))

    def test_bad_arithmetic_and_missing_claims_fail(self):
        good = claim(RUN, SKIPPED)
        cases = {
            "bad arithmetic": claim(RUN, SKIPPED, RUN - SKIPPED - 1),
            "more skips than runs": claim(10, 20, 0),
            "missing result": "no result here\n",
            "duplicate result": good + good,
            "missing passed": f"**{RUN} tests run, OK ({SKIPPED} skipped)**\n",
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                path = self.write("README.md", text)
                self.assertTrue(guard.check([path]), label)

    def test_cli_exit_codes_and_output(self):
        good = self.write("README.md", claim(RUN, SKIPPED))
        bad = self.write("BAD.md", claim(1517, 5))
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = guard.main([str(good)])
        self.assertEqual(code, 0)
        self.assertIn(f"matches measured {RUN} run / {SKIPPED} skipped", stdout.getvalue())
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = guard.main([str(bad)])
        self.assertEqual(code, 1)
        self.assertIn(f"expected {RUN} run / {SKIPPED} skipped", stderr.getvalue())
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = guard.main(["--expected", "1517", "--skipped", "5", str(bad)])
        self.assertEqual(code, 0)

    def test_cli_rejects_impossible_baseline(self):
        path = self.write("README.md", claim(RUN, SKIPPED))
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                guard.main(["--expected", "5", "--skipped", "10", str(path)])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
