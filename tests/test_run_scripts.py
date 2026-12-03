"""Launcher tests: argument parsing only, no CLI import and no server started.

Both launchers expose GARBAGE_RUN_DEBUG=1, which prints the exact argv as
NUL-separated tokens instead of running Python. That makes spaces, Unicode and
environment-derived flags observable without starting the web server.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN_SH = ROOT / "scripts" / "run.sh"
RUN_PS1 = ROOT / "scripts" / "run.ps1"
BASH = shutil.which("bash") or "/bin/bash"
PWSH = shutil.which("pwsh") or shutil.which("powershell")


class _LauncherTestsMixin:
    """Shared assertions; each subclass supplies the interpreter under test."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # The path itself contains a space and a non-ASCII character.
        self.stub = Path(self.temp.name) / "python falso ✓"
        self.stub.write_text(
            '#!/bin/sh\nprintf \'%s\\n\' "${FAKE_PY_VERSION:-3.11}"\n',
            encoding="utf-8",
        )
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)
        self.env = dict(os.environ)
        self.env["GARBAGE_RUN_DEBUG"] = "1"
        self.env["FAKE_PY_VERSION"] = "3.11"

    def _run(self, *args, env=None):
        raise NotImplementedError

    @staticmethod
    def _tokens(result):
        tokens = result.stdout.split(b"\0")
        if tokens and tokens[-1] == b"":
            tokens.pop()
        return [token.decode("utf-8") for token in tokens]

    def _argv(self, *args, env=None):
        result = self._run(*args, env=env)
        self.assertEqual(
            result.returncode, 0, result.stderr.decode("utf-8", "replace")
        )
        tokens = self._tokens(result)
        # run.ps1 launches `py -3` when that is the interpreter it discovers,
        # so the version selector may sit between the executable and `-m`.
        if tokens[1:2] == ["-3"]:
            tokens = tokens[:1] + tokens[2:]
        self.assertGreaterEqual(len(tokens), 3)
        self.assertEqual(tokens[1:3], ["-m", "garbage_intel"])
        return tokens

    def test_spaces_and_unicode_survive(self):
        tokens = self._argv(
            "investigation",
            "create",
            "--name",
            "Relatório & Café",
            "--description",
            "dois  espaços",
        )
        self.assertEqual(
            tokens[3:],
            [
                "investigation",
                "create",
                "--name",
                "Relatório & Café",
                "--description",
                "dois  espaços",
            ],
        )

    def test_database_and_port_from_environment(self):
        env = dict(self.env)
        env["GARBAGE_DATABASE"] = "banco com espaços.sqlite3"
        env["GARBAGE_PORT"] = "9123"
        tokens = self._argv("serve", env=env)
        self.assertEqual(
            tokens[3:],
            [
                "--database",
                "banco com espaços.sqlite3",
                "serve",
                "--port",
                "9123",
            ],
        )

    def test_explicit_flags_win_over_environment(self):
        env = dict(self.env)
        env["GARBAGE_DATABASE"] = "ambiente.sqlite3"
        env["GARBAGE_PORT"] = "9123"
        tokens = self._argv(
            "--database", "explicito.sqlite3", "serve", "--port", "4321", env=env
        )
        self.assertEqual(
            tokens[3:],
            ["--database", "explicito.sqlite3", "serve", "--port", "4321"],
        )

    def test_port_environment_is_scoped_to_serve_and_app(self):
        env = dict(self.env)
        env["GARBAGE_PORT"] = "9123"
        self.assertEqual(self._argv("doctor", env=env)[3:], ["doctor"])
        self.assertEqual(self._argv("app", env=env)[3:], ["app", "--port", "9123"])

    def test_missing_python_message(self):
        env = dict(self.env)
        env["GARBAGE_PYTHON"] = str(Path(self.temp.name) / "inexistente")
        result = self._run("doctor", env=env)
        self.assertEqual(result.returncode, 127)
        error = result.stderr.decode("utf-8", "replace")
        self.assertIn("GARBAGE_PYTHON", error)
        self.assertIn("not an executable", error)


class ShellLauncherTests(_LauncherTestsMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.env["GARBAGE_PYTHON"] = str(self.stub)

    def _run(self, *args, env=None):
        return subprocess.run(
            [BASH, str(RUN_SH), *args],
            env=env if env is not None else self.env,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_relative_python_override_is_resolved(self):
        env = dict(self.env)
        try:
            override = os.path.relpath(self.stub, ROOT)
        except ValueError:
            self.skipTest(
                "the temporary directory and the repository are on different Windows drives"
            )
        env["GARBAGE_PYTHON"] = override
        tokens = self._argv("doctor", env=env)
        self.assertEqual(Path(tokens[0]).resolve(), self.stub.resolve())

    def test_shell_syntax(self):
        for shell in ("sh", "bash"):
            with self.subTest(shell=shell):
                executable = shutil.which(shell) or shell
                if os.name == "nt" and "system32" in executable.lower():
                    # The WSL launcher answers "bash" first on Windows runners
                    # and exits 1 with no distribution; use Git's bash beside sh.
                    sibling = shutil.which("sh")
                    candidate = Path(sibling).with_name("bash.exe") if sibling else None
                    if candidate is None or not candidate.is_file():
                        self.skipTest("only the WSL bash launcher is available")
                    executable = str(candidate)
                result = subprocess.run(
                    # Git Bash needs a POSIX path; backslashes would be eaten.
                    [executable, "-n", RUN_SH.as_posix()],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(
                    result.returncode, 0, result.stderr.decode("utf-8", "replace")
                )

    def test_no_interpreter_on_path_message(self):
        env = dict(self.env)
        env.pop("GARBAGE_PYTHON", None)
        env["PATH"] = str(Path(self.temp.name) / "empty-bin")
        result = self._run("doctor", env=env)
        self.assertEqual(result.returncode, 127)
        error = result.stderr.decode("utf-8", "replace")
        self.assertIn("GARBAGE requires Python 3.10 or newer", error)
        self.assertIn("No Python interpreter was found on PATH", error)

    def test_old_python_message(self):
        env = dict(self.env)
        env["FAKE_PY_VERSION"] = "3.9"
        result = self._run("doctor", env=env)
        self.assertEqual(result.returncode, 2)
        error = result.stderr.decode("utf-8", "replace")
        self.assertIn("GARBAGE requires Python 3.10 or newer", error)
        self.assertIn("3.9", error)

    def test_newer_python_major_is_accepted(self):
        env = dict(self.env)
        env["FAKE_PY_VERSION"] = "4.0"
        self.assertEqual(self._run("doctor", env=env).returncode, 0)

    def test_invalid_port_from_environment_message(self):
        env = dict(self.env)
        env["GARBAGE_PORT"] = "sete"
        result = self._run("serve", env=env)
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "GARBAGE_PORT must be a number",
            result.stderr.decode("utf-8", "replace"),
        )


@unittest.skipUnless(PWSH, "PowerShell is not available")
class PowerShellLauncherTests(_LauncherTestsMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # The POSIX stub is not a PowerShell command; use the interpreter
        # discovered by run.ps1 itself.
        self.env.pop("GARBAGE_PYTHON", None)
        self.env.pop("FAKE_PY_VERSION", None)

    def _run(self, *args, env=None):
        return subprocess.run(
            [PWSH, "-NoProfile", "-File", str(RUN_PS1), *args],
            env=env if env is not None else self.env,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )


if __name__ == "__main__":
    unittest.main()
