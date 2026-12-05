"""BagIt evidence packaging and manifest validation (G-0021/G-0022)."""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from garbage_intel import bagit
from garbage_intel.bagit import BagItError


class BagItTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        (self.source / "nested").mkdir(parents=True)
        (self.source / "a.txt").write_bytes(b"alpha\n")
        (self.source / "nested" / "b.bin").write_bytes(bytes(range(256)))
        self.original = {
            path.relative_to(self.source).as_posix(): path.read_bytes()
            for path in self.source.rglob("*")
            if path.is_file()
        }

    def tearDown(self):
        self.tmp.cleanup()

    def make_bag(self, **options):
        return bagit.create_bag(self.source, self.root / "bag", **options)

    def test_create_and_verify_roundtrip_keeps_source_unchanged(self):
        result = self.make_bag(
            algorithms=("sha256", "sha512"), bag_info={"Contact-Name": "Analyst"}
        )
        bag = Path(result["bag_dir"])
        self.assertTrue(result["valid"])
        self.assertEqual(result["algorithms"], ["sha256", "sha512"])
        self.assertEqual(result["file_count"], 2)
        self.assertEqual(result["payload_oxum"], f"{result['payload_bytes']}.2")
        self.assertEqual(
            (bag / "bagit.txt").read_text(encoding="utf-8").splitlines(),
            ["BagIt-Version: 1.0", "Tag-File-Character-Encoding: UTF-8"],
        )
        self.assertIn("Contact-Name: Analyst", (bag / "bag-info.txt").read_text(encoding="utf-8"))
        self.assertTrue((bag / "data" / "nested" / "b.bin").is_file())
        self.assertFalse((bag / "fetch.txt").exists())

        after = {
            path.relative_to(self.source).as_posix(): path.read_bytes()
            for path in self.source.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after, self.original)

        report = bagit.verify_bag(bag)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["bagit_version"], "1.0")
        self.assertEqual(report["algorithms"], ["sha256", "sha512"])
        self.assertEqual(report["counts"]["verified"], 2)
        self.assertEqual(report["counts"]["errors"], 0)
        self.assertEqual(report["bag_info"]["contact-name"], "Analyst")
        files = {item["path"]: item for item in report["files"]}
        self.assertEqual(
            files["data/a.txt"]["digests"]["sha256"],
            hashlib.sha256(self.original["a.txt"]).hexdigest(),
        )
        self.assertEqual(
            files["data/nested/b.bin"]["digests"]["sha512"],
            hashlib.sha512(self.original["nested/b.bin"]).hexdigest(),
        )

    def test_manifest_lines_are_relative_and_match_hashes(self):
        result = self.make_bag(algorithms=("sha256",))
        bag = Path(result["bag_dir"])
        lines = (bag / "manifest-sha256.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(line.endswith(("data/a.txt", "data/nested/b.bin")) for line in lines))
        for line in lines:
            digest, path = line.split()
            expected = hashlib.sha256((bag / path).read_bytes()).hexdigest()
            self.assertEqual(digest, expected)

    def test_verify_detects_corrupted_hash(self):
        result = self.make_bag(algorithms=("sha256", "sha512"))
        bag = Path(result["bag_dir"])
        (bag / "data" / "nested" / "b.bin").write_bytes(b"tampered")
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertEqual({item["algorithm"] for item in report["mismatched"]}, {"sha256", "sha512"})
        self.assertTrue(all(item["path"] == "data/nested/b.bin" for item in report["mismatched"]))
        self.assertEqual(report["counts"]["verified"], 1)
        self.assertEqual(report["counts"]["mismatched"], 2)

    def test_verify_detects_missing_payload_file(self):
        result = self.make_bag(algorithms=("sha256",))
        bag = Path(result["bag_dir"])
        (bag / "data" / "a.txt").unlink()
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertEqual([item["path"] for item in report["missing"]], ["data/a.txt"])
        self.assertEqual(report["missing"][0]["algorithms"], ["sha256"])
        self.assertEqual(report["counts"]["missing"], 1)

    def test_verify_refuses_path_traversal_and_absolute_paths(self):
        result = self.make_bag(algorithms=("sha256",))
        bag = Path(result["bag_dir"])
        outside = self.root / "outside.txt"
        outside.write_bytes(b"secret")
        digest = hashlib.sha256(b"secret").hexdigest()
        manifest = bag / "manifest-sha256.txt"
        manifest.write_text(
            "\n".join(
                [
                    f"{digest}  data/../../outside.txt",
                    f"{digest}  /etc/passwd",
                    f"{digest}  data/%2e%2e/outside.txt",
                    f"{digest}  C:\\Windows\\win.ini",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (bag / "fetch.txt").write_text(
            f"https://example.invalid/x.bin 10 data/../../../outside.txt\n", encoding="utf-8"
        )
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertEqual(report["files"], [], "the bag must be refused before hashing any path")
        self.assertEqual(
            [item["code"] for item in report["errors"]].count("UNSAFE_PATH"), 5
        )
        self.assertTrue(all("secret" not in str(item) for item in report["files"]))

    def test_verify_detects_extra_payload_file(self):
        result = self.make_bag(algorithms=("sha256",))
        bag = Path(result["bag_dir"])
        (bag / "data" / "extra.txt").write_bytes(b"not in manifest")
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertEqual(report["unmanifested"], ["data/extra.txt"])
        self.assertEqual(report["counts"]["unmanifested"], 1)

    def test_sha512_only_bag(self):
        result = self.make_bag(algorithms=("sha512",))
        bag = Path(result["bag_dir"])
        self.assertEqual(result["algorithms"], ["sha512"])
        self.assertTrue((bag / "manifest-sha512.txt").is_file())
        self.assertFalse((bag / "manifest-sha256.txt").exists())
        report = bagit.verify_bag(bag)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["algorithms"], ["sha512"])
        self.assertEqual(
            {item["path"] for item in report["files"]},
            {"data/a.txt", "data/nested/b.bin"},
        )

    def test_fetch_entry_is_never_downloaded_and_becomes_valid_when_present(self):
        result = self.make_bag(fetch={"data/remote.bin": "https://example.invalid/remote.bin"})
        bag = Path(result["bag_dir"])
        self.assertIn(
            "https://example.invalid/remote.bin - data/remote.bin",
            (bag / "fetch.txt").read_text(encoding="utf-8"),
        )
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertTrue(report["fetch"][0]["pending"])
        self.assertEqual(report["counts"]["fetch_pending"], 1)
        self.assertIn("FETCH_PENDING", [item["code"] for item in report["errors"]])

        content = b"remote content"
        (bag / "data" / "remote.bin").write_bytes(content)
        manifest = bag / "manifest-sha256.txt"
        manifest.write_text(
            manifest.read_text(encoding="utf-8")
            + f"{hashlib.sha256(content).hexdigest()}  data/remote.bin\n",
            encoding="utf-8",
        )
        report = bagit.verify_bag(bag)
        self.assertTrue(report["valid"], report["errors"])
        self.assertTrue(report["fetch"][0]["present"])
        self.assertFalse(report["fetch"][0]["pending"])
        self.assertEqual(report["counts"]["verified"], 3)

    def test_create_refuses_nested_output_and_symbolic_links(self):
        with self.assertRaises(BagItError):
            bagit.create_bag(self.source, self.source / "bag")
        (self.source / "link").symlink_to(self.source / "a.txt")
        with self.assertRaises(BagItError):
            self.make_bag()
        after = {
            path.relative_to(self.source).as_posix(): path.read_bytes()
            for path in self.source.rglob("*")
            if path.is_file() and not path.is_symlink()
        }
        self.assertEqual(after, self.original)

    @unittest.skipIf(
        os.name == "nt", "NTFS cannot store a newline in a filename"
    )
    def test_create_refuses_filenames_that_break_manifest_lines(self):
        # A newline in a filename would be written raw into manifest-*.txt,
        # producing a bag that create_bag called valid but verify_bag rejects.
        weird = self.source / "bad\nname.txt"
        weird.write_bytes(b"payload")
        with self.assertRaises(BagItError):
            self.make_bag()
        self.assertEqual(weird.read_bytes(), b"payload")
        self.assertFalse((self.root / "bag").exists())

    def test_invalid_declaration_and_missing_manifest_are_reported(self):
        result = self.make_bag()
        bag = Path(result["bag_dir"])
        (bag / "bagit.txt").write_text("BagIt-Version: 9.9\nTag-File-Character-Encoding: UTF-8\n", encoding="utf-8")
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertIn("UNSUPPORTED_VERSION", [item["code"] for item in report["errors"]])

        (bag / "bagit.txt").write_text("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n", encoding="utf-8")
        (bag / "manifest-sha256.txt").unlink()
        report = bagit.verify_bag(bag)
        self.assertFalse(report["valid"])
        self.assertIn("NO_MANIFEST", [item["code"] for item in report["errors"]])

    def test_percent_in_filename_is_encoded_once_and_verifies(self):
        (self.source / "100% done.txt").write_bytes(b"percent")
        result = self.make_bag()
        bag = Path(result["bag_dir"])
        self.assertIn("data/100%25 done.txt", (bag / "manifest-sha256.txt").read_text(encoding="utf-8"))
        report = bagit.verify_bag(bag)
        self.assertTrue(report["valid"], report["errors"])
        self.assertIn("data/100% done.txt", {item["path"] for item in report["files"]})


if __name__ == "__main__":
    unittest.main()
