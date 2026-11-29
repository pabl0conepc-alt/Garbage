"""Tests for tools/log_viewer.py: local, masked, bounded log viewing."""

import ast
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "log_viewer.py"
sys.path.insert(0, str(ROOT / "tools"))

import log_viewer as lv  # noqa: E402

SECRET = "sk-live-9f8e7d6c5b4a3210"
SAMPLE = (
    "2026-01-02T03:04:05Z INFO [auth.service] login accepted\n"
    f"2026-01-02T03:05:06Z ERROR api failed key {SECRET}\n"
    "[2026-01-03T10:00:00Z] [WARNING] [worker] retry scheduled\n"
    '{"timestamp":"2026-01-04T00:00:00Z","level":"critical",'
    '"component":"backup","message":"disk full token=zzzz9999"}\n'
    "plain line without structure\n"
)


class MaskSecretsTests(unittest.TestCase):
    def test_known_secret_and_credential_shapes_are_masked(self):
        encoded = quote(SECRET, safe="")
        message = (
            f"GET /v1?api_key={encoded} failed Authorization: Bearer {SECRET}"
        )
        result = lv.mask_secrets(message, SECRET)
        self.assertNotIn(SECRET, result)
        self.assertNotIn(encoded, result)
        self.assertIn("***", result)
        self.assertIn("GET /v1?api_key=", result)
        self.assertEqual(
            lv.mask_secrets('{"password": "hunter2", "note": "ok"}'),
            '{"password": "***", "note": "ok"}',
        )

    def test_short_explicit_secret_is_still_removed(self):
        self.assertNotIn("abc", lv.mask_secrets("token value abc here", "abc"))
        self.assertEqual(lv.mask_secrets(None, SECRET), "")
        self.assertEqual(lv.mask_secrets("", SECRET), "")

    def test_control_characters_are_collapsed(self):
        result = lv.mask_secrets("first\nsecond\tthird")
        self.assertNotIn("\n", result)
        self.assertNotIn("\t", result)
        self.assertIn("first second third", result)


class ParsingAndFilterTests(unittest.TestCase):
    def test_parse_line_supports_bracketed_json_plain_and_unknown(self):
        bracketed = lv.parse_line(
            "[2026-01-03T10:00:00Z] [WARNING] [worker] retry",
            source="app.log",
            line_number=7,
        )
        self.assertEqual(bracketed.timestamp, "2026-01-03T10:00:00Z")
        self.assertEqual(bracketed.level, "WARNING")
        self.assertEqual(bracketed.component, "worker")
        self.assertEqual(bracketed.message, "retry")

        structured = lv.parse_line(
            "2026-01-02T03:04:05Z INFO [auth.service] login",
            source="app.log",
            line_number=1,
        )
        self.assertEqual(structured.component, "auth.service")
        self.assertEqual(structured.level, "INFO")

        entry = lv.parse_line(
            '{"timestamp":"2026-01-04T00:00:00Z","level":"fatal",'
            '"component":"backup","message":"disk full"}',
            source="app.log",
            line_number=2,
        )
        self.assertEqual(entry.level, "CRITICAL")
        self.assertEqual(entry.component, "backup")
        self.assertEqual(entry.message, "disk full")

        unknown = lv.parse_line("plain text", source="app.log", line_number=3)
        self.assertIsNone(unknown.level)
        self.assertIsNone(unknown.timestamp)
        self.assertEqual(unknown.message, "plain text")
        self.assertIsNone(
            lv.parse_line("   ", source="app.log", line_number=4)
        )

    def test_boundaries_and_level_aliases(self):
        self.assertEqual(lv.level_weight("warn"), lv.LEVEL_WEIGHTS["WARNING"])
        self.assertEqual(lv.level_weight("FATAL"), lv.LEVEL_WEIGHTS["CRITICAL"])
        self.assertIsNone(lv.level_weight("verbose"))
        end = lv.parse_boundary("2026-01-03", end=True)
        self.assertEqual(end.hour, 23)
        self.assertEqual(end.microsecond, 999999)
        with self.assertRaises(lv.LogViewerError):
            lv.parse_boundary("yesterday")

    def test_filters_by_level_period_and_component(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "app.log"
            path.write_text(SAMPLE, encoding="utf-8")

            def stamps(**kwargs):
                data = json.loads(lv.view([str(path)], fmt="json", **kwargs))
                return [row["timestamp"] for row in data["records"]]

            self.assertEqual(
                stamps(level="ERROR"),
                ["2026-01-02T03:05:06Z", "2026-01-04T00:00:00Z"],
            )
            self.assertEqual(
                stamps(since="2026-01-02T03:05:00Z", until="2026-01-03"),
                ["2026-01-02T03:05:06Z", "2026-01-03T10:00:00Z"],
            )
            self.assertEqual(stamps(components=["WORK"]), ["2026-01-03T10:00:00Z"])
            self.assertEqual(
                stamps(components=["auth", "backup"]),
                ["2026-01-02T03:04:05Z", "2026-01-04T00:00:00Z"],
            )


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "app.log"
        self.path.write_text(SAMPLE, encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_text_output_masks_secrets(self):
        output = lv.view([str(self.path)], secrets=[SECRET])
        self.assertNotIn(SECRET, output)
        self.assertIn("***", output)
        self.assertIn(f"{self.path}:2:", output)
        self.assertIn("plain line without structure", output)

    def test_csv_output_is_parseable_and_masked(self):
        output = lv.view([str(self.path)], fmt="csv", secrets=[SECRET])
        rows = list(csv.reader(io.StringIO(output)))
        self.assertEqual(rows[0], lv._CSV_HEADER)
        self.assertEqual(len(rows), len(SAMPLE.strip().splitlines()) + 1)
        self.assertEqual(rows[3][2], "worker")
        self.assertNotIn(SECRET, output)

    def test_json_output_has_metadata_and_masked_records(self):
        data = json.loads(lv.view([str(self.path)], fmt="json", secrets=[SECRET]))
        self.assertEqual(data["matched"], 5)
        self.assertEqual(data["returned"], 5)
        self.assertFalse(data["truncated"])
        self.assertEqual(data["stats"]["lines_read"], 5)
        self.assertEqual(data["records"][1]["level"], "ERROR")
        self.assertIn("***", data["records"][1]["message"])
        self.assertNotIn(SECRET, json.dumps(data))


class LimitTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "app.log"
        self.path.write_text(SAMPLE, encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_max_lines_truncates_and_reports_it(self):
        data = json.loads(
            lv.view([str(self.path)], fmt="json", max_lines=2, secrets=[SECRET])
        )
        self.assertEqual(data["returned"], 2)
        self.assertTrue(data["truncated"])
        self.assertEqual(data["matched"], 3)

    def test_max_bytes_bounds_the_final_payload(self):
        output = lv.view([str(self.path)], fmt="json", max_bytes=400)
        self.assertLessEqual(len(output.encode("utf-8")), 400)
        data = json.loads(output)
        self.assertTrue(data["truncated"])
        self.assertLess(data["returned"], 5)

    def test_long_line_is_clipped_and_tail_never_leaks(self):
        tail = f" END_WITH_SECRET={SECRET}"
        self.path.write_text("X" * 200 + tail + "\n", encoding="utf-8")
        output = lv.view(
            [str(self.path)],
            fmt="json",
            max_line_bytes=40,
            secrets=[SECRET],
        )
        data = json.loads(output)
        self.assertEqual(data["stats"]["lines_clipped"], 1)
        self.assertNotIn(SECRET, output)
        self.assertNotIn("END_WITH_SECRET", output)
        self.assertEqual(data["records"][0]["message"], "X" * 40)


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True,
            text=True,
            input=stdin,
            check=False,
        )

    def test_secret_never_reaches_stdout_or_stderr(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "app.log"
            path.write_text(SAMPLE, encoding="utf-8")
            result = self.run_cli(str(path), "--secret", SECRET, "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(SECRET, result.stdout)
            self.assertNotIn(SECRET, result.stderr)
            self.assertIn("***", result.stdout)

            missing = Path(temp_dir) / f"{SECRET}.log"
            bad_path = self.run_cli(str(missing), "--secret", SECRET)
            self.assertEqual(bad_path.returncode, 2)
            self.assertNotIn(SECRET, bad_path.stderr)

    def test_invalid_inputs_exit_two(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "app.log"
            path.write_text(SAMPLE, encoding="utf-8")
            for args in (
                (),
                (str(path), "--format", "yaml", "--secret", SECRET),
                (str(path), "--since", "yesterday"),
                (str(path), "--level", "verbose"),
                (str(path), "--max-lines", "0"),
            ):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_stdin_and_multiple_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "first.log"
            second = Path(temp_dir) / "second.log"
            first.write_text("2026-01-02 INFO [api] first\n", encoding="utf-8")
            second.write_text("2026-01-03 ERROR [db] second\n", encoding="utf-8")

            result = self.run_cli(
                str(first), str(second), "--format", "json", "--level", "INFO"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(len(data["records"]), 2)

            piped = self.run_cli(
                "-", "--format", "json", "--component", "work", stdin=SAMPLE
            )
            self.assertEqual(piped.returncode, 0, piped.stderr)
            data = json.loads(piped.stdout)
            self.assertEqual([row["component"] for row in data["records"]], ["worker"])
            self.assertEqual(data["records"][0]["source"], "-")


class StdlibOnlyTests(unittest.TestCase):
    def test_no_network_or_database_imports(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        allowed = {
            "__future__",
            "argparse",
            "base64",
            "csv",
            "dataclasses",
            "datetime",
            "io",
            "json",
            "pathlib",
            "re",
            "sys",
            "typing",
        }
        self.assertLessEqual(imported, allowed)
        forbidden = {"socket", "ssl", "http", "urllib", "sqlite3", "requests", "subprocess"}
        self.assertFalse(imported & forbidden)


if __name__ == "__main__":
    unittest.main()
