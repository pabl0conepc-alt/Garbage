"""CLI UX contract: aliases, --json, early validation and actionable errors."""

import contextlib
import importlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


class CliUxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "intel.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def capture(self, *args, database=None):
        output, errors = io.StringIO(), io.StringIO()
        target = self.database if database is None else database
        argv = ["--database", str(target), *args]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            try:
                status = main(argv)
            except SystemExit as raised:
                status = raised.code
        return status, output.getvalue(), errors.getvalue()

    def ok(self, *args, database=None):
        status, output, errors = self.capture(*args, database=database)
        self.assertEqual(status, 0, errors)
        return json.loads(output)

    def seed_case(self):
        self.ok("init")
        case = self.ok("investigation", "create", "--name", "CLI UX case")
        return case["id"]

    def observation_args(self, case_id, *, title="Public notice"):
        return (
            "observation",
            "add",
            "--investigation-id",
            case_id,
            "--title",
            title,
            "--content",
            "Observed value 203.0.113.8",
            "--source-reference",
            "https://example.test/notice",
            "--collection-basis",
            "public",
        )

    def help_output(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit) as raised:
                main(list(args))
        self.assertEqual(raised.exception.code, 0, errors.getvalue())
        return output.getvalue()

    def assert_cli_error(self, fragment, hint, *args, database=None):
        status, output, errors = self.capture(*args, database=database)
        self.assertEqual(status, 2, errors)
        self.assertEqual(output, "")
        self.assertIn(fragment, errors)
        self.assertIn("hint:", errors)
        self.assertIn(hint, errors)
        return errors

    def test_short_aliases_match_canonical_commands(self):
        self.assertTrue(self.ok("i")["initialized"])
        case_id = self.ok("inv", "new", "--name", "Alias case")["id"]
        observation = self.ok(*self.observation_args(case_id))
        self.assertEqual(observation["collection_basis"], "public")
        self.assertEqual([item["id"] for item in self.ok("inv", "ls")], [case_id])
        self.assertEqual(
            self.ok("inv", "get", "--investigation-id", case_id)["investigation"]["name"],
            "Alias case",
        )
        self.assertTrue(
            self.ok("inv", "tl", "--investigation-id", case_id)["events"]
        )

        evidence = Path(self.temp.name) / "evidence.bin"
        evidence.write_bytes(b"ux evidence")
        hashed = self.ok(
            "fx", "hash", "--investigation-id", case_id, "--path", str(evidence)
        )
        self.assertEqual(hashed["observation"]["collection_basis"], "user-provided")
        metadata_database = str(Path(self.temp.name) / "metadata.sqlite3")
        metadata = self.ok(
            "fx", "metadata", "--path", str(evidence), database=metadata_database
        )
        self.assertEqual(metadata["file_name"], "evidence.bin")
        self.assertFalse(Path(metadata_database).exists())

        closed = self.ok(
            "inv",
            "status",
            "--investigation-id",
            case_id,
            "--status",
            "closed",
        )
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(self.ok("rep", "--investigation-id", case_id)["investigation"]["status"], "closed")

        second_case = self.ok("case", "new", "--name", "Second case")["id"]
        self.ok("obs", "log", *self.observation_args(second_case)[2:])

        archive = Path(self.temp.name) / "archive.json"
        self.assertEqual(self.ok("bk", "--output", str(archive))["format"], "garbage-evidence-archive")
        restored = str(Path(self.temp.name) / "restored.sqlite3")
        self.ok("imp", "--input", str(archive), database=restored)
        self.assertEqual(
            {item["id"] for item in self.ok("investigation", "list", database=restored)},
            {case_id, second_case},
        )

        with patch("garbage_intel.cli.cached_status", return_value={"cache": "mocked"}):
            self.assertEqual(self.ok("ti", "kev", "status")["cache"], "mocked")
        with patch(
            "garbage_intel.cli.refresh_cisa_kev",
            return_value={"refresh_status": "mocked"},
        ) as refresh:
            self.assertEqual(self.ok("ti", "kev", "update")["refresh_status"], "mocked")
            refresh.assert_called_once_with(self.database, force=False)
        with patch("garbage_intel.cli.list_cached", return_value={"items": []}) as listed:
            self.assertEqual(self.ok("ti", "kev", "ls")["items"], [])
            listed.assert_called_once_with(self.database, search="", limit=25)
        status, output, errors = self.capture("doc")
        self.assertIn(status, (0, 2), errors)
        self.assertIsInstance(json.loads(output), dict)

        with patch("garbage_intel.cli.serve") as mocked_serve:
            status, output, errors = self.capture("web", "--port", "8000")
        self.assertEqual(status, 0, errors)
        self.assertEqual(output, "")
        mocked_serve.assert_called_once_with(self.database, 8000)
        with patch("garbage_intel.desktop.run") as mocked_app:
            status, output, errors = self.capture("desktop", "--port", "0")
        self.assertEqual(status, 0, errors)
        self.assertEqual(output, "")
        mocked_app.assert_called_once_with(self.database, engine="auto", port=0)

    def test_json_flag_is_accepted_at_any_depth_and_wraps_rendered_reports(self):
        case_id = self.seed_case()
        for fmt in ("csv", "html", "json"):
            result = self.ok(
                "report", "--investigation-id", case_id, "--format", fmt, "--json"
            )
            self.assertEqual(result["format"], fmt)
            self.assertIn("report", result)
        self.assertEqual(result["report"]["investigation"]["name"], "CLI UX case")
        self.assertIn(
            "investigation_id",
            self.ok("report", "--investigation-id", case_id, "--format", "csv", "--json")["report"],
        )
        self.assertIn(
            "<title>",
            self.ok("report", "--investigation-id", case_id, "--format", "html", "--json")["report"],
        )

        self.assertIsInstance(self.ok("--json", "investigation", "list"), list)
        self.assertIsInstance(self.ok("investigation", "--json", "list"), list)
        self.assertIsInstance(self.ok("investigation", "list", "--json"), list)

        output_path = Path(self.temp.name) / "wrapped.csv"
        written = self.ok(
            "report",
            "--investigation-id",
            case_id,
            "--format",
            "csv",
            "--output",
            str(output_path),
            "--json",
        )
        self.assertEqual(written["output"], str(output_path))
        self.assertNotIn("report", written)
        self.assertTrue(output_path.is_file())

        status, output, errors = self.capture(
            "report", "--investigation-id", case_id, "--format", "csv"
        )
        self.assertEqual(status, 0, errors)
        with self.assertRaises(json.JSONDecodeError):
            json.loads(output)

    def test_json_mode_reports_errors_as_json_and_keeps_exit_code_two(self):
        status, output, errors = self.capture(
            "investigation", "show", "--investigation-id", "missing-id", "--json"
        )
        self.assertEqual(status, 2)
        self.assertEqual(output, "")
        payload = json.loads(errors)
        self.assertEqual(payload["command"], "investigation")
        self.assertIn("investigation not found", payload["error"]["message"])
        self.assertIn("investigation list", payload["error"]["hint"])

        status, output, errors = self.capture("--json", "investigation", "create")
        self.assertEqual(status, 2)
        self.assertEqual(output, "")
        self.assertIn("required", json.loads(errors)["error"]["message"])

        status, output, errors = self.capture("--json", "not-a-command")
        self.assertEqual(status, 2)
        self.assertEqual(output, "")
        payload = json.loads(errors)
        self.assertIn("invalid choice", payload["error"]["message"])
        self.assertIn("--help", payload["error"]["hint"])

        case_id = self.seed_case()
        self.ok("investigation", "set-status", "--investigation-id", case_id, "--status", "closed")
        status, output, errors = self.capture(*self.observation_args(case_id), "--json")
        self.assertEqual(status, 2)
        payload = json.loads(errors)
        self.assertEqual(payload["error"]["code"], "CONFLICT")
        self.assertIn("set-status", payload["error"]["hint"])

    def test_text_errors_include_actionable_hints(self):
        case_id = self.seed_case()
        self.ok(
            "investigation", "set-status", "--investigation-id", case_id, "--status", "closed"
        )
        self.assert_cli_error(
            "investigation not found",
            "investigation list",
            "investigation",
            "show",
            "--investigation-id",
            "missing-id",
        )
        self.assert_cli_error(
            "investigation is closed",
            "--status open",
            *self.observation_args(case_id),
        )
        self.assert_cli_error(
            "port must be between 0 and 65535",
            "--port 8000",
            "serve",
            "--port",
            "70000",
        )
        self.assert_cli_error(
            "limit must be between 1 and 100",
            "--limit 25",
            "intel",
            "kev",
            "list",
            "--limit",
            "0",
        )
        self.assert_cli_error(
            "archive input must be an existing regular file",
            "garbage backup --output archive.json",
            "import",
            "--input",
            str(Path(self.temp.name) / "missing.json"),
        )
        self.assert_cli_error(
            "does not exist or is not a regular file",
            "--path",
            "forensics",
            "hash-file",
            "--investigation-id",
            case_id,
            "--path",
            str(Path(self.temp.name) / "missing.bin"),
        )
        self.assert_cli_error(
            "no CISA KEV cache",
            "garbage intel kev refresh",
            "intel",
            "kev",
            "status",
        )

    def test_invalid_arguments_are_rejected_before_database_creation(self):
        existing = Path(self.temp.name) / "already.txt"
        existing.write_text("keep")
        cases = (
            ("empty name", ("investigation", "create", "--name", "   ")),
            ("empty id", ("investigation", "show", "--investigation-id", "")),
            ("bad timestamp", (*self.observation_args("case-id"), "--observed-at", "yesterday")),
            ("empty title", ("observation", "add", "--investigation-id", "case-id", "--title", "", "--content", "C", "--source-reference", "note://x", "--collection-basis", "public")),
            ("bad serve port", ("serve", "--port", "70000")),
            ("bad app port", ("app", "--port", "-1")),
            ("bad KEV limit", ("intel", "kev", "list", "--limit", "101")),
            ("existing report output", ("report", "--investigation-id", "case-id", "--output", str(existing))),
            ("existing backup output", ("backup", "--output", str(existing))),
            ("missing hash input", ("forensics", "hash-file", "--investigation-id", "case-id", "--path", str(Path(self.temp.name) / "absent.bin"))),
        )
        for index, (label, args) in enumerate(cases):
            with self.subTest(label):
                database = Path(self.temp.name) / f"unused-{index}.sqlite3"
                status, output, errors = self.capture(*args, database=str(database))
                self.assertEqual(status, 2, errors)
                self.assertEqual(output, "")
                self.assertIn("hint:", errors)
                self.assertFalse(database.exists(), f"{label} created the database")

    def test_database_path_must_be_a_file_and_hint_is_actionable(self):
        self.assert_cli_error(
            "database path is a directory",
            "--database must point to a SQLite file",
            "init",
            database=self.temp.name,
        )

    def test_help_is_documented_per_command_and_lists_aliases(self):
        root = self.help_output("--help")
        self.assertIn("Examples:", root)
        self.assertIn("Aliases:", root)
        self.assertIn("--json", root)
        self.assertIn("--database", root)

        investigation = self.help_output("investigation", "--help")
        self.assertIn("create (new)", investigation)
        self.assertIn("list (ls)", investigation)
        self.assertIn("Example:", investigation)

        observation = self.help_output("observation", "add", "--help")
        self.assertIn("{public,authorized,user-provided}", observation)
        self.assertIn("--observed-at", observation)
        self.assertIn("ISO 8601", observation)

        report = self.help_output("report", "--help")
        self.assertIn("--format {json,html,csv}", report)
        self.assertIn("--json", report)

        forensics = self.help_output("forensics", "--help")
        self.assertIn("hash-file (hash)", forensics)
        self.assertIn("document-metadata (metadata)", forensics)

    def test_canonical_commands_keep_output_and_exit_codes(self):
        self.assertTrue(self.ok("init")["initialized"])
        self.ok("init")
        case_id = self.ok("investigation", "create", "--name", "Canonical")["id"]
        observation = self.ok(*self.observation_args(case_id, title="Canonical notice"))
        self.assertEqual(observation["title"], "Canonical notice")
        report = self.ok("report", "--investigation-id", case_id)
        self.assertEqual(report["investigation"]["name"], "Canonical")

        archive = Path(self.temp.name) / "canonical.json"
        self.assertTrue(self.ok("backup", "--output", str(archive))["created"])
        status, _, errors = self.capture("backup", "--output", str(archive))
        self.assertEqual(status, 2)
        self.assertIn("backup destination already exists", errors)

        export = Path(self.temp.name) / "canonical.csv"
        self.ok("report", "--investigation-id", case_id, "--format", "csv", "--output", str(export))
        status, _, errors = self.capture(
            "report", "--investigation-id", case_id, "--format", "csv", "--output", str(export)
        )
        self.assertEqual(status, 2)
        self.assertIn("output already exists", errors)

        self.ok("investigation", "set-status", "--investigation-id", case_id, "--status", "closed")
        status, _, errors = self.capture(*self.observation_args(case_id))
        self.assertEqual(status, 2)
        self.assertIn("investigation is closed", errors)

        document = Path(self.temp.name) / "notes.txt"
        document.write_text("Analyst notes")
        read_only_database = str(Path(self.temp.name) / "no-database.sqlite3")
        metadata = self.ok(
            "forensics", "document-metadata", "--path", str(document), database=read_only_database
        )
        self.assertEqual(metadata["file_name"], "notes.txt")
        self.assertFalse(Path(read_only_database).exists())

    def test_module_entry_point_is_inert_on_import_and_matches_cli(self):
        module = importlib.import_module("garbage_intel.__main__")
        self.assertTrue(callable(module.main))
        version = subprocess.run(
            [sys.executable, "-m", "garbage_intel", "--version"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertTrue(version.stdout.startswith("garbage "))
        doctor = subprocess.run(
            [sys.executable, "-m", "garbage_intel", "--json", "doctor"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertIn(doctor.returncode, (0, 2), doctor.stderr)
        self.assertIsInstance(json.loads(doctor.stdout), dict)


if __name__ == "__main__":
    unittest.main()
