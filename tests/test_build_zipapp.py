import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _make_project(root: Path) -> Path:
    """Create a small synthetic project so no real workspace data is bundled."""
    tools = root / "tools"
    tools.mkdir(parents=True)
    shutil.copy(ROOT / "tools" / "build_zipapp.py", tools / "build_zipapp.py")

    package = root / "garbage_intel"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "intel_keys.py").write_text("VALUE = 'placeholder'\n", encoding="utf-8")
    (package / ".env").write_text("SNIPER_X_API_KEY=secret\n", encoding="utf-8")
    (package / "id_rsa").write_text("not a real key\n", encoding="utf-8")
    (package / "__pycache__").mkdir()
    (package / "__pycache__" / "intel_keys.pyc").write_bytes(b"cache")
    (package / ".garbage").mkdir()
    (package / ".garbage" / "case.db").write_bytes(b"private case data")

    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("<html>GARBAGE</html>", encoding="utf-8")
    (web / "operator.pem").write_text("-----BEGIN PRIVATE KEY-----", encoding="utf-8")
    (web / ".env.local").write_text("SECRET=1", encoding="utf-8")
    return root


def _run_tool(project: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(project / "tools" / "build_zipapp.py"), *args],
        cwd=project,
        capture_output=True,
        text=True,
        check=False,
    )


def _rewrite_zip(
    source: Path, target: Path, *, drop: set[str] | None = None, replace: dict[str, bytes] | None = None
) -> None:
    """Copy a zipapp, dropping or replacing selected entries."""
    drop = drop or set()
    replace = replace or {}
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(target, "w") as copy:
        for item in original.infolist():
            if item.filename in drop:
                continue
            copy.writestr(item, replace.get(item.filename, original.read(item.filename)))
        for name, data in replace.items():
            if name not in original.namelist():
                copy.writestr(name, data)


def _manifest_entries(archive: zipfile.ZipFile) -> dict[str, str]:
    lines = archive.read("MANIFEST.sha256").decode("utf-8").splitlines()
    return {
        name: digest
        for digest, name in (
            line.split("  ", 1) for line in lines if line and not line.startswith("#")
        )
    }


class ZipappBuildTests(unittest.TestCase):
    def test_builds_runnable_archive_with_web_assets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "garbage.pyz"
            build = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "build_zipapp.py"),
                    "--output",
                    str(output),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            self.assertTrue(output.is_file())

            version = subprocess.run(
                [sys.executable, str(output), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(version.returncode, 0, version.stderr)
            self.assertIn("garbage 0.1.0", version.stdout)

            with zipfile.ZipFile(output) as archive:
                self.assertIn("web/index.html", archive.namelist())

            server = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    str(output),
                    "serve",
                    "--port",
                    "0",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                address = server.stdout.readline().strip()
                self.assertIn("http://127.0.0.1:", address)
                with urllib.request.urlopen(
                    address.rsplit(" ", 1)[-1], timeout=5
                ) as page:
                    self.assertIn(b"GARBAGE", page.read())
            finally:
                server.terminate()
                server.wait(timeout=5)
                server.stdout.close()
                server.stderr.close()

    def test_refuses_to_overwrite_an_existing_archive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "existing.pyz"
            output.write_bytes(b"preserve")
            build = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "build_zipapp.py"),
                    "--output",
                    str(output),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(build.returncode, 2)
            self.assertIn("output already exists", build.stderr)
            self.assertEqual(output.read_bytes(), b"preserve")

    def test_build_excludes_caches_and_credentials(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            output = Path(temp_dir) / "dist" / "garbage.pyz"
            build = _run_tool(project, "--output", str(output))
            self.assertEqual(build.returncode, 0, build.stderr)

            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
                self.assertIn("__main__.py", names)
                self.assertIn("garbage_intel/__init__.py", names)
                self.assertIn("garbage_intel/intel_keys.py", names)
                self.assertIn("web/index.html", names)
                self.assertIn("MANIFEST.sha256", names)
                for name in names:
                    self.assertNotIn("__pycache__", name)
                    self.assertNotIn(".garbage", name)
                    self.assertFalse(name.endswith((".pyc", ".pem", ".key")))
                    self.assertFalse(name.endswith((".env", ".env.local", "id_rsa")))
            self.assertIn("manifest verified", build.stdout)

    def test_manifest_matches_archive_contents(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            output = Path(temp_dir) / "garbage.pyz"
            self.assertEqual(_run_tool(project, "--output", str(output)).returncode, 0)

            with zipfile.ZipFile(output) as archive:
                listed = _manifest_entries(archive)
                actual = {
                    name
                    for name in archive.namelist()
                    if name != "MANIFEST.sha256" and not name.endswith("/")
                }
                self.assertEqual(set(listed), actual)
                for name, digest in listed.items():
                    self.assertEqual(
                        digest, hashlib.sha256(archive.read(name)).hexdigest(), name
                    )

    def test_manifest_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            first = Path(temp_dir) / "first.pyz"
            second = Path(temp_dir) / "second.pyz"
            self.assertEqual(_run_tool(project, "--output", str(first)).returncode, 0)
            self.assertEqual(_run_tool(project, "--output", str(second)).returncode, 0)
            with zipfile.ZipFile(first) as a, zipfile.ZipFile(second) as b:
                self.assertEqual(
                    a.read("MANIFEST.sha256"), b.read("MANIFEST.sha256")
                )

    def test_check_accepts_a_fresh_archive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            output = Path(temp_dir) / "garbage.pyz"
            self.assertEqual(_run_tool(project, "--output", str(output)).returncode, 0)
            checked = _run_tool(project, "--check", str(output))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("Verified", checked.stdout)

    def test_check_detects_modified_member(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            fresh = Path(temp_dir) / "fresh.pyz"
            tampered = Path(temp_dir) / "tampered.pyz"
            self.assertEqual(_run_tool(project, "--output", str(fresh)).returncode, 0)
            _rewrite_zip(fresh, tampered, replace={"web/index.html": b"tampered"})

            checked = _run_tool(project, "--check", str(tampered))
            self.assertEqual(checked.returncode, 1)
            self.assertIn("hash mismatch: web/index.html", checked.stderr)
            self.assertIn("verification failed", checked.stderr)

    def test_check_detects_missing_and_extra_members(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            fresh = Path(temp_dir) / "fresh.pyz"
            altered = Path(temp_dir) / "altered.pyz"
            self.assertEqual(_run_tool(project, "--output", str(fresh)).returncode, 0)
            _rewrite_zip(
                fresh,
                altered,
                drop={"garbage_intel/__init__.py"},
                replace={"web/extra.js": b"untracked"},
            )

            checked = _run_tool(project, "--check", str(altered))
            self.assertEqual(checked.returncode, 1)
            self.assertIn("missing required member: garbage_intel/__init__.py", checked.stderr)
            self.assertIn("manifest lists a missing file", checked.stderr)
            self.assertIn("file missing from manifest: web/extra.js", checked.stderr)

    def test_check_detects_missing_manifest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            fresh = Path(temp_dir) / "fresh.pyz"
            altered = Path(temp_dir) / "altered.pyz"
            self.assertEqual(_run_tool(project, "--output", str(fresh)).returncode, 0)
            _rewrite_zip(fresh, altered, drop={"MANIFEST.sha256"})

            checked = _run_tool(project, "--check", str(altered))
            self.assertEqual(checked.returncode, 1)
            self.assertIn("missing integrity manifest: MANIFEST.sha256", checked.stderr)

    def test_check_reports_invalid_or_missing_archive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            junk = Path(temp_dir) / "junk.pyz"
            junk.write_bytes(b"not a zip")

            invalid = _run_tool(project, "--check", str(junk))
            self.assertEqual(invalid.returncode, 1)
            self.assertIn("not a valid zipapp", invalid.stderr)

            missing = _run_tool(project, "--check", str(Path(temp_dir) / "nope.pyz"))
            self.assertEqual(missing.returncode, 2)
            self.assertIn("archive not found", missing.stderr)

    def test_build_rejects_output_inside_source_tree(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = _make_project(Path(temp_dir) / "project")
            output = project / "garbage_intel" / "inside.pyz"
            build = _run_tool(project, "--output", str(output))
            self.assertEqual(build.returncode, 2)
            self.assertIn("output must not be placed inside", build.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
