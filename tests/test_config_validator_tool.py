"""Tests for the standalone config validator CLI (tools/config_validator.py)."""

from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TOOL_PATH = ROOT / "tools" / "config_validator.py"
_SPEC = importlib.util.spec_from_file_location("config_validator_tool", TOOL_PATH)
cv = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = cv
_SPEC.loader.exec_module(cv)

from garbage_intel.db import DEFAULT_SETTINGS, SETTING_SCHEMA  # noqa: E402


SECRET = "sk-aBcDeF1234567890xyzQ"
AWS_KEY = "AKIA1234567890ABCDEF"


def make_database(path: Path, settings: dict[str, str] | None = None) -> None:
    path.unlink(missing_ok=True)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE application_settings "
            "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE intel_api_keys "
            "(provider_id TEXT PRIMARY KEY, secret TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE taxii_servers "
            "(id TEXT PRIMARY KEY, password TEXT NOT NULL DEFAULT '')"
        )
        connection.execute(
            "CREATE TABLE plugin_registry "
            "(id TEXT PRIMARY KEY, approved_sha256 TEXT NOT NULL DEFAULT '')"
        )
        values = dict(DEFAULT_SETTINGS if settings is None else settings)
        connection.executemany(
            "INSERT INTO application_settings (key, value) VALUES (?, ?)",
            sorted(values.items()),
        )
        connection.commit()
    finally:
        connection.close()
    os.chmod(path, 0o600)


def write_plugin(
    plugins_dir: Path, folder: str, manifest: dict | str, *, approved: bool = True
) -> Path:
    plugin_dir = plugins_dir / folder
    plugin_dir.mkdir(parents=True, exist_ok=True)
    (plugin_dir / "plugin.json").write_text(
        manifest if isinstance(manifest, str) else json.dumps(manifest),
        encoding="utf-8",
    )
    return plugin_dir


def valid_manifest(**overrides) -> dict:
    manifest = {
        "id": "demo",
        "name": "Demo",
        "version": "1.0",
        "description": "Local transform",
        "author": "analyst",
        "entry": "main.py",
        "accepts": ["domain"],
        "outputs": [],
        "permissions": {},
    }
    manifest.update(overrides)
    return manifest


def checks(report: dict) -> set[str]:
    return {item["check"] for item in report["findings"]}


class ConfigValidatorToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "intelligence.sqlite3"
        self.plugins = self.root / "plugins"
        self.plugins.mkdir()
        # A minimal environment keeps the validator from reading this machine's
        # real settings. Windows still needs SYSTEMROOT and friends to start a
        # Python child at all: without them CPython dies while initialising
        # hash randomisation, so the CLI tests would see an empty stdout.
        self.env = {"HOME": str(self.root), "PATH": os.environ.get("PATH", "")}
        for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT"):
            if name in os.environ:
                self.env[name] = os.environ[name]

    def report(self, settings=None, *, env=None, plugin_ids=(), env_file=None):
        make_database(self.database, settings)
        for plugin_id in plugin_ids:
            connection = sqlite3.connect(self.database)
            connection.execute(
                "INSERT INTO plugin_registry (id, approved_sha256) VALUES (?, ?)",
                (plugin_id, "a" * 64),
            )
            connection.commit()
            connection.close()
        return cv.validate_workspace(
            database=self.database,
            plugins_dir=self.plugins,
            env_file=env_file,
            env={} if env is None else env,
        )

    def cli(self, *args, env=None):
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            cwd=ROOT,
            env=self.env if env is None else env,
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_no_secret(self, secret: str, *outputs: str) -> None:
        for output in outputs:
            self.assertNotIn(secret, output)

    def test_clean_workspace_has_no_findings(self):
        report = self.report()
        self.assertTrue(report["ok"])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["findings"], [])

    def test_setting_rules_match_application_schema(self):
        expected = {
            entry["key"]: (entry["type"], tuple(entry["options"]))
            for entry in SETTING_SCHEMA
        }
        self.assertEqual(cv.SETTING_RULES, expected)

    def test_secret_detector_accepts_known_shapes_and_rejects_noise(self):
        for value in (
            SECRET,
            AWS_KEY,
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "api_key = supersecretvalue123456",
        ):
            with self.subTest(value=value[:8]):
                self.assertTrue(cv.looks_like_secret(value))
        for value in (
            "dark",
            "1200",
            "anthropic/claude-sonnet-5-5",
            "a" * 64,
            "ses_9f8e7d6c5b4a3210fedcba",
            "",
        ):
            with self.subTest(value=value[:8]):
                self.assertFalse(cv.looks_like_secret(value))

    def test_out_of_range_and_non_numeric_settings(self):
        settings = dict(DEFAULT_SETTINGS)
        settings["intel.max_workers"] = "999"
        settings["intel.connector_timeout_seconds"] = "not-a-number"
        settings["board.autosave_delay_ms"] = "12"
        report = self.report(settings)
        self.assertEqual(report["summary"]["high"], 3)
        fix_text = " ".join(item["fix"] for item in report["findings"])
        self.assertIn("1 and 16", fix_text)
        self.assertIn("5 and 300", fix_text)
        self.assertIn("300 and 30000", fix_text)
        self.assert_no_secret(
            "999", "not-a-number", json.dumps(report)
        )

    def test_unknown_setting_is_low_severity(self):
        settings = dict(DEFAULT_SETTINGS)
        settings["custom.unknown"] = "value"
        report = self.report(settings)
        self.assertEqual([item["check"] for item in report["findings"]], ["unknown_setting"])
        self.assertEqual(report["findings"][0]["severity"], "low")
        self.assertFalse(report["ok"])  # any finding makes the report non-clean

    def test_secret_in_setting_is_critical_and_never_printed(self):
        settings = dict(DEFAULT_SETTINGS)
        settings["ai.model"] = SECRET
        report = self.report(settings)
        finding = next(item for item in report["findings"] if item["check"] == "plaintext_secret")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["location"], "application_settings:ai.model")
        self.assertIn("environment variable", finding["fix"])
        self.assert_no_secret(SECRET, json.dumps(report), cv.format_report(report))

    def test_stored_api_keys_and_taxii_passwords_are_flagged_without_values(self):
        make_database(self.database)
        connection = sqlite3.connect(self.database)
        connection.execute(
            "INSERT INTO intel_api_keys (provider_id, secret) VALUES (?, ?)",
            ("virustotal", AWS_KEY),
        )
        connection.execute(
            "INSERT INTO taxii_servers (id, password) VALUES (?, ?)",
            ("server", "hunter2password123"),
        )
        connection.commit()
        connection.close()
        report = cv.validate_workspace(
            database=self.database, plugins_dir=self.plugins, env={}
        )
        found = checks(report)
        self.assertIn("plaintext_secret", found)
        severities = {
            item["location"]: item["severity"] for item in report["findings"]
        }
        self.assertEqual(severities["intel_api_keys.secret"], "medium")
        self.assertEqual(severities["taxii_servers.password"], "high")
        self.assert_no_secret(
            AWS_KEY, "hunter2password123", json.dumps(report), cv.format_report(report)
        )

    def test_insecure_endpoint_is_flagged(self):
        settings = dict(DEFAULT_SETTINGS)
        settings["ai.base_url"] = "http://operator:password@example.com/v1"
        report = self.report(settings)
        found = checks(report)
        self.assertIn("credential_in_endpoint", found)
        self.assertIn("insecure_transport", found)
        self.assertIn("critical", {item["severity"] for item in report["findings"]})
        self.assert_no_secret("password", json.dumps(report), cv.format_report(report))

        # A secret in the endpoint URL is caught by the secret rule instead.
        settings["ai.base_url"] = f"https://example.com/v1?key={SECRET}"
        secret_report = self.report(settings)
        self.assertIn("plaintext_secret", checks(secret_report))
        self.assert_no_secret(SECRET, json.dumps(secret_report), cv.format_report(secret_report))

    def test_loose_database_permissions_and_symlink(self):
        make_database(self.database)
        if os.name == "posix":
            # Windows derives mode bits from the read-only flag, so 0o644 and
            # 0o600 are indistinguishable there; chmod stays POSIX-only.
            os.chmod(self.database, 0o644)
            findings = cv.scan_database(self.database)
            permission = next(item for item in findings if item.check == "loose_permissions")
            self.assertEqual(permission.severity, "high")
            self.assertIn("chmod 600", permission.fix)

        link = self.root / "linked.sqlite3"
        try:
            link.symlink_to(self.database)
        except (OSError, NotImplementedError):
            self.skipTest("creating a symlink needs developer mode or elevation on Windows")
        link_findings = cv.scan_database(link)
        self.assertIn("insecure_path", {item.check for item in link_findings})

    def test_environment_secret_only_flagged_in_non_secret_variable(self):
        report = self.report(
            env={
                "GARBAGE_EXTRA_CONFIG": "api_key=supersecretvalue123456",
                "SNIPER_VIRUSTOTAL_API_KEY": SECRET,
                "SNIPER_GOOGLE_CSE_CX": "0123456789-abcdefghijkl",
            }
        )
        environment_findings = [
            item for item in report["findings"] if item["source"] == "environment"
        ]
        self.assertEqual(
            [item["location"] for item in environment_findings], ["GARBAGE_EXTRA_CONFIG"]
        )
        self.assertEqual(environment_findings[0]["severity"], "high")
        self.assert_no_secret(
            "supersecretvalue123456", SECRET, json.dumps(report), cv.format_report(report)
        )

    def test_env_file_plaintext_secret_and_permissions(self):
        env_file = self.root / ".env"
        env_file.write_text(f"SNIPER_OTX_API_KEY=otxsecret1234567890\n", encoding="utf-8")
        os.chmod(env_file, 0o600)
        report = self.report(env_file=env_file)
        env_findings = [item for item in report["findings"] if item["source"] == "env_file"]
        self.assertEqual([item["check"] for item in env_findings], ["plaintext_secret"])
        self.assertEqual(env_findings[0]["severity"], "high")
        self.assert_no_secret(
            "otxsecret1234567890", json.dumps(report), cv.format_report(report)
        )

        if os.name == "posix":
            # Windows derives mode bits from the read-only flag, so 0o644 and
            # 0o600 are indistinguishable there and the check is POSIX-only.
            os.chmod(env_file, 0o644)
            checks_with_perms = {item.check for item in cv.scan_env_file(env_file)}
            self.assertIn("loose_permissions", checks_with_perms)

    def test_environment_path_variables(self):
        findings = cv.scan_environment(
            {
                "GARBAGE_TESSERACT": "../outside/tesseract",
                "GARBAGE_PLUGINS_DIR": "/tmp/plugins",
            }
        )
        self.assertIn("insecure_path", {item.check for item in findings})
        self.assertTrue(any("GARBAGE_TESSERACT" in item.location for item in findings))
        self.assertFalse(any("GARBAGE_PLUGINS_DIR" in item.location for item in findings))

    def test_valid_plugin_manifest_is_clean(self):
        write_plugin(self.plugins, "demo", valid_manifest())
        findings = cv.scan_plugin_manifests(self.plugins, approved_ids={"demo"})
        self.assertEqual(findings, [])

    def test_plugin_manifest_violations(self):
        write_plugin(
            self.plugins,
            "demo",
            valid_manifest(
                entry="../evil.py",
                permissions={
                    "network": ["*", "127.0.0.1"],
                    "contacts_target": True,
                    "max_requests": 999,
                    "timeout_seconds": 0,
                    "max_output_kb": 2048,
                },
                extra_field="ignored",
            ),
        )
        findings = cv.scan_plugin_manifests(self.plugins, approved_ids=set())
        by_check: dict[str, list] = {}
        for finding in findings:
            by_check.setdefault(finding.check, []).append(finding)
        self.assertIn("insecure_path", by_check)
        self.assertEqual(len(by_check["insecure_network_permission"]), 2)
        self.assertEqual(len(by_check["out_of_range"]), 3)
        self.assertEqual(by_check["out_of_range"][0].severity, "high")
        self.assertIn("unknown_manifest_field", by_check)
        self.assertIn("target_contact", by_check)
        self.assertIn("not_approved", by_check)

    def test_secret_in_plugin_manifest_never_printed(self):
        write_plugin(
            self.plugins,
            "demo",
            valid_manifest(description=f"Use {SECRET} for the endpoint"),
        )
        findings = cv.scan_plugin_manifests(self.plugins, approved_ids={"demo"})
        secret_findings = [item for item in findings if item.check == "plaintext_secret"]
        self.assertEqual(len(secret_findings), 1)
        self.assertEqual(secret_findings[0].severity, "critical")
        self.assertFalse(any(item.check == "not_approved" for item in findings))
        rendered = cv.format_report(
            {
                "database": str(self.database),
                "plugins_dir": str(self.plugins),
                "env_file": None,
                "findings": [item.as_dict() for item in findings],
                "summary": {"total": len(findings)},
            }
        )
        self.assert_no_secret(SECRET, rendered, json.dumps([f.as_dict() for f in findings]))

    def test_missing_and_invalid_manifests(self):
        (self.plugins / "empty").mkdir()
        write_plugin(self.plugins, "broken", "{not json")
        findings = cv.scan_plugin_manifests(self.plugins)
        self.assertIn("manifest_missing", {item.check for item in findings})
        self.assertIn("invalid_json", {item.check for item in findings})

    @unittest.skipUnless(
        os.name == "posix",
        "Windows synthesises mode bits and has no group/world write flag",
    )
    def test_plugin_folder_permissions(self):
        plugin_dir = write_plugin(self.plugins, "demo", valid_manifest())
        os.chmod(plugin_dir, 0o777)
        findings = cv.scan_plugin_manifests(self.plugins, approved_ids={"demo"})
        self.assertTrue(
            any(
                item.check == "loose_permissions" and "plugin:demo" in item.location
                for item in findings
            )
        )

    def test_missing_database_reports_info_instead_of_failing(self):
        report = cv.validate_workspace(
            database=self.root / "absent.sqlite3", plugins_dir=self.plugins, env={}
        )
        self.assertIn("database_missing", checks(report))
        self.assertIn("info", {item["severity"] for item in report["findings"]})

    def test_cli_clean_run_and_severity_threshold(self):
        make_database(self.database)
        args = ["--database", str(self.database), "--plugins-dir", str(self.plugins)]
        clean = self.cli(*args)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertIn("No configuration findings.", clean.stdout)

        settings = dict(DEFAULT_SETTINGS)
        settings["custom.unknown"] = "value"
        make_database(self.database, settings)
        default_threshold = self.cli(*args)
        self.assertEqual(default_threshold.returncode, 0, default_threshold.stderr)
        strict = self.cli(*args, "--fail-on", "low")
        self.assertEqual(strict.returncode, 1, strict.stderr)
        self.assertIn("[low]", strict.stdout)
        self.assertIn("Fix:", strict.stdout)

        never_fail = self.cli(*args, "--fail-on", "none")
        self.assertEqual(never_fail.returncode, 0, never_fail.stderr)

    def test_cli_json_output_contains_severity_and_never_the_secret(self):
        settings = dict(DEFAULT_SETTINGS)
        settings["ai.model"] = SECRET
        settings["intel.max_workers"] = "999"
        make_database(self.database, settings)
        result = self.cli(
            "--database",
            str(self.database),
            "--plugins-dir",
            str(self.plugins),
            "--json",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIn("critical", {item["severity"] for item in payload["findings"]})
        self.assertTrue(all("fix" in item and "severity" in item for item in payload["findings"]))
        self.assert_no_secret(SECRET, result.stdout, result.stderr)


if __name__ == "__main__":
    unittest.main()
