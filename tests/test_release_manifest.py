"""Tests for tools/release_manifest.py (stdlib only, offline, read-only fixtures)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "release_manifest.py"
SPEC = importlib.util.spec_from_file_location("release_manifest_tool", TOOL)
rm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rm)


# RFC 8032 test seed; used only to build signatures for the tests. The tool
# itself has no signing path and never accepts private key material.
_TEST_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_TEST_VECTORS = (
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
)


def _test_public_key(seed: bytes = _TEST_SEED) -> bytes:
    digest = hashlib.sha512(seed).digest()
    scalar = bytearray(digest[:32])
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return rm._encode_point(rm._point_mul(rm._B, int.from_bytes(scalar, "little")))


def _test_sign(message: bytes, seed: bytes = _TEST_SEED) -> bytes:
    """Create a detached Ed25519 signature for tests only (never used by the tool)."""
    digest = hashlib.sha512(seed).digest()
    scalar = bytearray(digest[:32])
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    a = int.from_bytes(scalar, "little")
    prefix = digest[32:]
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % rm._L
    encoded_r = rm._encode_point(rm._point_mul(rm._B, r))
    k = int.from_bytes(hashlib.sha512(encoded_r + _test_public_key(seed) + message).digest(), "little") % rm._L
    return encoded_r + ((r + k * a) % rm._L).to_bytes(32, "little")


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "dist").mkdir()
        (self.root / "docs").mkdir()
        (self.root / "native" / "core").mkdir(parents=True)
        (self.root / "garbage_intel").mkdir()
        self.files = {
            "dist/garbage.pyz": b"PK\x03\x04fake-zipapp",
            "docs/RELEASE_MANIFEST.md": b"# release\n",
            "native/core/lib.c": b"int main(void) { return 0; }\n",
        }
        for relative, data in self.files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        (self.root / "garbage_intel" / "__init__.py").write_text(
            '__version__ = "2.3.4"\n', encoding="utf-8"
        )

    def _run_cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL), *arguments],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    # -- artifact discovery and hashing ---------------------------------

    def test_collect_artifacts_covers_zipapp_docs_and_native(self):
        entries = rm.collect_artifacts(self.root)
        self.assertEqual(
            [entry["path"] for entry in entries],
            ["dist/garbage.pyz", "docs/RELEASE_MANIFEST.md", "native/core/lib.c"],
        )
        self.assertEqual([entry["kind"] for entry in entries], ["zipapp", "doc", "native"])
        for entry in entries:
            self.assertEqual(entry["sha256"], hashlib.sha256(self.files[entry["path"]]).hexdigest())
            self.assertEqual(entry["size_bytes"], len(self.files[entry["path"]]))

    def test_collect_artifacts_ignores_caches_and_explicit_patterns(self):
        (self.root / "dist" / "cache.pyc").write_bytes(b"compiled")
        (self.root / "native" / "__pycache__").mkdir()
        (self.root / "native" / "__pycache__" / "lib.cpython.pyc").write_bytes(b"compiled")
        (self.root / "docs" / "draft.tmp").write_bytes(b"draft")
        entries = rm.collect_artifacts(self.root, exclude=["*.tmp", "docs/draft*"])
        paths = [entry["path"] for entry in entries]
        self.assertNotIn("dist/cache.pyc", paths)
        self.assertNotIn("native/__pycache__/lib.cpython.pyc", paths)
        self.assertNotIn("docs/draft.tmp", paths)

    def test_extra_artifact_is_hashed_and_classified(self):
        (self.root / "notes.txt").write_bytes(b"extra")
        entries = rm.collect_artifacts(self.root, extra=["notes.txt"])
        extra = next(entry for entry in entries if entry["path"] == "notes.txt")
        self.assertEqual(extra["kind"], "other")
        self.assertEqual(extra["sha256"], hashlib.sha256(b"extra").hexdigest())
        with self.assertRaises(rm.ReleaseManifestError):
            rm.collect_artifacts(self.root, extra=["missing.txt"])

    # -- manifest lifecycle ---------------------------------------------

    def test_manifest_is_versioned_and_deterministic(self):
        first = rm.build_manifest(root=self.root, python_version="3.12.1")
        second = rm.build_manifest(root=self.root, python_version="3.12.1")
        self.assertEqual(first, second)
        self.assertEqual(first["manifest_version"], rm.MANIFEST_VERSION)
        self.assertEqual(first["release"], "2.3.4")
        self.assertEqual(first["python_requires"], ">=3.10.0")
        self.assertEqual(len(first["artifacts"]), 3)
        self.assertEqual(rm.canonical_bytes(first), rm.canonical_bytes(second))

        destination = self.root / "dist" / "release-manifest.json"
        written = rm.write_manifest(destination, first)
        loaded, raw = rm.load_manifest(destination)
        self.assertEqual(raw, written)
        self.assertEqual(loaded, first)
        self.assertEqual(rm.verify_artifacts(loaded, self.root), [])

    def test_verify_artifacts_detects_missing_modified_and_unsafe_entries(self):
        manifest = rm.build_manifest(root=self.root)
        (self.root / "docs" / "RELEASE_MANIFEST.md").write_bytes(b"# tampered\n")
        problems = rm.verify_artifacts(manifest, self.root)
        self.assertTrue(any("hash mismatch" in item for item in problems))

        (self.root / "dist" / "garbage.pyz").unlink()
        problems = rm.verify_artifacts(manifest, self.root)
        self.assertTrue(any("missing artifact" in item for item in problems))

        unsafe = dict(manifest, artifacts=[{"path": "../secret", "sha256": "0" * 64}])
        self.assertIn("unsafe artifact path: ../secret", rm.verify_artifacts(unsafe, self.root))

    def test_load_manifest_rejects_unknown_version_and_bad_json(self):
        destination = self.root / "dist" / "release-manifest.json"
        destination.write_text(json.dumps({"manifest_version": 99, "artifacts": []}), encoding="utf-8")
        with self.assertRaises(rm.ReleaseManifestError):
            rm.load_manifest(destination)
        destination.write_text("not json", encoding="utf-8")
        with self.assertRaises(rm.ReleaseManifestError):
            rm.load_manifest(destination)

    # -- Python compatibility -------------------------------------------

    def test_python_compatibility_boundaries_and_invalid_input(self):
        self.assertTrue(rm.check_python_compatibility("3.10", "3.10")["compatible"])
        self.assertTrue(rm.check_python_compatibility("3.14.2", "3.10")["compatible"])
        self.assertFalse(rm.check_python_compatibility("3.9.9", "3.10")["compatible"])
        self.assertFalse(rm.check_python_compatibility("3.15", "3.10", "3.14")["compatible"])
        report = rm.check_python_compatibility("3.9", "3.10")
        self.assertIn("older", report["reason"])
        self.assertEqual(report["minimum"], "3.10.0")
        with self.assertRaises(rm.ReleaseManifestError):
            rm.parse_python_version("python3.10")

    # -- detached signature verification --------------------------------

    def test_ed25519_matches_rfc8032_vectors_and_rejects_tampering(self):
        for public_key, message, signature in _TEST_VECTORS:
            self.assertTrue(
                rm.ed25519_verify(bytes.fromhex(message), bytes.fromhex(signature), bytes.fromhex(public_key))
            )
            self.assertFalse(
                rm.ed25519_verify(bytes.fromhex(message) + b"x", bytes.fromhex(signature), bytes.fromhex(public_key))
            )
        self.assertFalse(rm.ed25519_verify(b"", "00" * 64, "00" * 32))
        self.assertFalse(rm.ed25519_verify(b"", b"short", _test_public_key()))

    def test_verification_accepts_hex_and_raw_key_material(self):
        message = b"release manifest bytes"
        signature = _test_sign(message)
        public_key = _test_public_key()
        self.assertTrue(rm.ed25519_verify(message, signature, public_key))
        self.assertTrue(rm.ed25519_verify(message, signature.hex(), public_key.hex()))
        broken = bytearray(signature)
        broken[10] ^= 1
        self.assertFalse(rm.ed25519_verify(message, bytes(broken), public_key))

    def test_verify_manifest_checks_signature_hashes_and_python(self):
        destination = self.root / "dist" / "release-manifest.json"
        rm.write_manifest(destination, rm.build_manifest(root=self.root))
        signature = self.root / "dist" / "release.sig"
        public_key = self.root / "dist" / "release.pub"
        signature.write_bytes(_test_sign(destination.read_bytes()))
        public_key.write_bytes(_test_public_key())

        report = rm.verify_manifest(destination, self.root, signature, public_key)
        self.assertTrue(report["ok"], report["issues"])
        self.assertEqual(report["signature"], "verified")
        self.assertEqual(report["artifacts_checked"], 3)
        self.assertTrue(report["python"]["compatible"])

        signature.write_bytes(_test_sign(b"different bytes"))
        report = rm.verify_manifest(destination, self.root, signature, public_key)
        self.assertFalse(report["ok"])
        self.assertEqual(report["signature"], "invalid")

        report = rm.verify_manifest(destination, self.root, signature)
        self.assertFalse(report["ok"])
        self.assertIn("without a public key", report["issues"][0])

        report = rm.verify_manifest(destination, self.root, check_files=False)
        self.assertTrue(report["ok"])
        self.assertEqual(report["artifacts_checked"], 0)

    # -- command line ----------------------------------------------------

    def test_cli_create_and_verify_round_trip(self):
        created = self._run_cli("create", "--root", str(self.root), "--release", "1.2.3")
        self.assertEqual(created.returncode, 0, created.stderr)
        manifest = self.root / "dist" / "release-manifest.json"
        self.assertTrue(manifest.is_file())
        self.assertIn("release 1.2.3", created.stdout)

        verified = self._run_cli("verify", "--root", str(self.root), "--manifest", str(manifest))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("OK", verified.stdout)

        (self.root / "native" / "core" / "lib.c").write_bytes(b"tampered")
        failed = self._run_cli("verify", "--root", str(self.root), "--manifest", str(manifest))
        self.assertEqual(failed.returncode, 1)
        self.assertIn("hash mismatch", failed.stderr)
        self.assertIn("FAILED", failed.stdout)

    def test_cli_signature_and_python_checks(self):
        manifest = self.root / "dist" / "release-manifest.json"
        rm.write_manifest(manifest, rm.build_manifest(root=self.root))
        signature = self.root / "dist" / "release.sig"
        public_key = self.root / "dist" / "release.pub"
        signature.write_bytes(_test_sign(manifest.read_bytes()))
        public_key.write_bytes(_test_public_key())

        good = self._run_cli(
            "verify", "--root", str(self.root), "--manifest", str(manifest),
            "--signature", str(signature), "--public-key", str(public_key),
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("signature verified", good.stdout)

        signature.write_bytes(b"x" * 64)
        bad = self._run_cli(
            "verify", "--root", str(self.root), "--manifest", str(manifest),
            "--signature", str(signature), "--public-key", str(public_key),
        )
        self.assertEqual(bad.returncode, 1)
        self.assertIn("signature does not match", bad.stderr)

        check = self._run_cli("check-python", "--minimum", "3.10", "--version", "3.12.0")
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("compatible", check.stdout)
        old = self._run_cli("check-python", "--minimum", "3.10", "--version", "3.9.9")
        self.assertEqual(old.returncode, 1)
        self.assertIn("incompatible", old.stdout)

    def test_tool_has_no_network_imports_or_signing_command(self):
        source = TOOL.read_text(encoding="utf-8")
        for banned in ("import socket", "import urllib", "import requests", "private_key"):
            self.assertNotIn(banned, source)
        help_text = self._run_cli("--help")
        self.assertIn("{create,verify,check-python}", help_text.stdout)
        self.assertNotIn("signing", help_text.stdout)


if __name__ == "__main__":
    unittest.main()
