"""Offline evidence export CLI: BagIt package, masking, classification, source safety."""

import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import bagit
from garbage_intel.db import initialize
from garbage_intel.evidence import add_evidence, storage_directory
from garbage_intel.store import create_investigation
from tools import evidence_export

ROOT = Path(__file__).resolve().parents[1]


class EvidenceExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.database = self.root / "case.sqlite3"
        initialize(str(self.database))
        self.case = create_investigation(str(self.database), "Caso Vidro", "Phishing")["id"]
        self.payload = b"conteudo da evidencia\n"
        self.evidence = add_evidence(
            str(self.database),
            investigation_id=self.case,
            title="Captura",
            description="api_key=SUPERSECRET123",
            data=self.payload,
            original_name="captura.txt",
        )
        self.output = self.root / "bag"

    def tearDown(self):
        self.temporary.cleanup()

    def run_cli(self, *extra, output=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        arguments = [
            "--case",
            self.case,
            "--output",
            str(output or self.output),
            "--database",
            str(self.database),
            *extra,
        ]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = evidence_export.main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def exported_manifest(self, bag=None):
        path = (bag or self.output) / "data" / "export.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def sql(self, statement, *params):
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            return connection.execute(statement, params).fetchall()

    def test_roundtrip_is_valid_and_source_is_untouched(self):
        stored = next(storage_directory(self.database).glob("*"))
        before = {
            "database": hashlib.sha256(self.database.read_bytes()).hexdigest(),
            "file": hashlib.sha256(stored.read_bytes()).hexdigest(),
            "custody": self.sql("SELECT COUNT(*) FROM evidence_events")[0][0],
            "activity": self.sql("SELECT COUNT(*) FROM activities")[0][0],
        }

        code, out, err = self.run_cli("--verify")
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["verify"]["valid"], result["verify"])
        self.assertEqual(result["counts"]["evidence_exported"], 1)
        self.assertEqual(result["counts"]["files_exported"], 1)
        self.assertEqual(result["algorithms"], ["sha256"])
        self.assertTrue((self.output / "manifest-sha256.txt").is_file())
        self.assertFalse((self.output / "fetch.txt").exists())
        self.assertEqual((self.output / "data" / "evidence" / "0001.txt").read_bytes(), self.payload)

        manifest = self.exported_manifest()
        self.assertEqual(manifest["case"]["name"], "Caso Vidro")
        self.assertEqual(manifest["evidence"][0]["actual_sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertTrue(manifest["evidence"][0]["digest_matches_recorded"])
        self.assertTrue(manifest["evidence"][0]["custody_intact"])
        self.assertEqual(len(manifest["evidence"][0]["custody"]), 1)

        after = {
            "database": hashlib.sha256(self.database.read_bytes()).hexdigest(),
            "file": hashlib.sha256(stored.read_bytes()).hexdigest(),
            "custody": self.sql("SELECT COUNT(*) FROM evidence_events")[0][0],
            "activity": self.sql("SELECT COUNT(*) FROM activities")[0][0],
        }
        self.assertEqual(after, before)

    def test_mask_sensitive_masks_text_but_not_payload_bytes(self):
        code, _, err = self.run_cli("--mask-sensitive", "--verify")
        self.assertEqual(code, 0, err)
        text = (self.output / "data" / "export.json").read_text(encoding="utf-8")
        self.assertNotIn("SUPERSECRET123", text)
        self.assertIn("api_key=***", text)
        self.assertEqual((self.output / "data" / "evidence" / "0001.txt").read_bytes(), self.payload)
        self.assertTrue(self.exported_manifest()["options"]["mask_sensitive"])

        other = self.root / "plain"
        code, _, err = self.run_cli(output=other)
        self.assertEqual(code, 0, err)
        plain = (other / "data" / "export.json").read_text(encoding="utf-8")
        self.assertIn("SUPERSECRET123", plain)

    def test_manifest_choice_controls_manifest_files(self):
        code, out, err = self.run_cli("--manifest", "both", "--verify")
        self.assertEqual(code, 0, err)
        self.assertTrue((self.output / "manifest-sha256.txt").is_file())
        self.assertTrue((self.output / "manifest-sha512.txt").is_file())
        self.assertEqual(json.loads(out)["verify"]["algorithms"], ["sha256", "sha512"])

        single = self.root / "sha512"
        code, out, err = self.run_cli("--manifest", "sha512", "--verify", output=single)
        self.assertEqual(code, 0, err)
        self.assertFalse((single / "manifest-sha256.txt").exists())
        self.assertTrue((single / "manifest-sha512.txt").is_file())
        self.assertEqual(json.loads(out)["algorithms"], ["sha512"])

    def test_restricted_evidence_is_skipped(self):
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("ALTER TABLE evidence ADD COLUMN classification TEXT NOT NULL DEFAULT ''")
            connection.execute(
                "UPDATE evidence SET classification = 'restricted', title = 'Restrita' WHERE id = ?",
                (self.evidence["id"],),
            )
        allowed = add_evidence(
            str(self.database),
            investigation_id=self.case,
            title="Liberada",
            data=b"ok\n",
            original_name="ok.txt",
        )
        self.assertTrue(allowed["id"])

        code, out, err = self.run_cli("--verify")
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["counts"]["evidence_total"], 2)
        self.assertEqual(result["counts"]["evidence_exported"], 1)
        self.assertEqual(result["counts"]["restricted_skipped"], 1)
        text = (self.output / "data" / "export.json").read_text(encoding="utf-8")
        self.assertNotIn("SUPERSECRET123", text)
        self.assertNotIn("Restrita", text)
        self.assertEqual(self.exported_manifest()["evidence"][0]["title"], "Liberada")
        self.assertTrue(result["verify"]["valid"])

    def test_restricted_case_is_refused(self):
        with contextlib.closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("ALTER TABLE investigations ADD COLUMN classification TEXT NOT NULL DEFAULT ''")
            connection.execute("UPDATE investigations SET classification = 'restrito' WHERE id = ?", (self.case,))
        code, _, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("restricted", err)
        self.assertFalse(self.output.exists())

    def test_refuses_overwrite_and_source_paths(self):
        self.output.mkdir()
        sentinel = self.output / "keep.txt"
        sentinel.write_bytes(b"preservar")
        code, _, err = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("output must not exist or be empty", err)
        self.assertEqual(sentinel.read_bytes(), b"preservar")

        code, _, err = self.run_cli(output=storage_directory(self.database))
        self.assertEqual(code, 2)
        self.assertIn("outside the source", err)

        code, _, err = self.run_cli("--case", "missing-case", output=self.root / "missing")
        self.assertEqual(code, 2)
        self.assertIn("case not found", err)

    def test_missing_stored_file_is_recorded_as_metadata_only(self):
        stored = next(storage_directory(self.database).glob("*"))
        stored.unlink()
        code, out, err = self.run_cli("--verify")
        self.assertEqual(code, 0, err)
        entry = self.exported_manifest()["evidence"][0]
        self.assertFalse(entry["has_file"])
        self.assertIsNone(entry["actual_sha256"])
        self.assertTrue(self.exported_manifest()["problems"])
        self.assertTrue(json.loads(out)["verify"]["valid"])

    def test_verify_failure_returns_exit_code_one(self):
        invalid = {
            "valid": False,
            "errors": [{"code": "MISMATCH", "message": "changed"}],
            "warnings": [],
            "counts": {"mismatched": 1},
        }
        with mock.patch.object(evidence_export.bagit, "verify_bag", return_value=invalid):
            code, out, err = self.run_cli("--verify")
        self.assertEqual(code, 1)
        self.assertIn("verification failed", err)
        self.assertFalse(json.loads(out)["verify"]["valid"])

    def test_exported_bag_fails_verification_after_tampering(self):
        code, _, err = self.run_cli()
        self.assertEqual(code, 0, err)
        (self.output / "data" / "evidence" / "0001.txt").write_bytes(b"alterado")
        report = bagit.verify_bag(self.output)
        self.assertFalse(report["valid"])
        self.assertEqual(report["counts"]["mismatched"], 1)


if __name__ == "__main__":
    unittest.main()
