"""Tests for the offline Git inventory / classify / index verbs (T004).

All fixtures are hand-crafted in memory: loose object bytes are built from a
``<type> <size>\\0<payload>`` framing compressed with zlib, and object ids are
the SHA-1 of that framing.  No real repository, subprocess or network is used.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from garbage_intel import git_inventory as gi


def loose_object(object_type: str, payload: bytes) -> tuple[str, bytes]:
    """Return ``(oid, loose_bytes)`` for a hand-crafted Git object."""
    framed = f"{object_type} {len(payload)}\0".encode("ascii") + payload
    return hashlib.sha1(framed).hexdigest(), zlib.compress(framed)


def pack_index(oids: list[str], offsets: list[int] | None = None) -> bytes:
    """Build a minimal version-2 pack index with a valid trailing SHA-1."""
    raw_oids = [bytes.fromhex(oid) for oid in oids]
    offsets = offsets or [12 * (index + 1) for index in range(len(oids))]
    counts = [0] * 256
    for oid in raw_oids:
        counts[oid[0]] += 1
    fanout: list[int] = []
    running = 0
    for value in counts:
        running += value
        fanout.append(running)
    body = b"\xfftOc" + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(raw_oids)
    body += b"".join(struct.pack(">I", 0) for _ in raw_oids)
    body += b"".join(struct.pack(">I", value) for value in offsets)
    body += b"\x22" * 20
    return body + hashlib.sha1(body).digest()


def sample_source() -> dict:
    commit_oid, commit_raw = loose_object("commit", b"tree abc\npayload\n")
    tree_oid, tree_raw = loose_object("tree", b"\x00tree-entries")
    blob_oid, blob_raw = loose_object("blob", b"hello world")
    tag_oid, tag_raw = loose_object("tag", b"object " + commit_oid.encode() + b"\ntype commit\n")
    return {
        "root": "/export/mock.git",
        "objects": {
            commit_oid: commit_raw,
            tree_oid: tree_raw,
            blob_oid: blob_raw,
            tag_oid: tag_raw,
        },
        "refs": {
            "HEAD": "ref: refs/heads/main",
            "refs/heads/main": commit_oid,
            "refs/remotes/origin/main": commit_oid,
        },
        "packed_refs": f"{tag_oid} refs/tags/v1\n{commit_oid} refs/heads/main\n",
        "packs": {"pack-a1b2.idx": b"\xff\x74\x4f\x43"},
    }


class InventoryGitTests(unittest.TestCase):
    def test_catalog_is_stable_deduplicated_and_sorted(self):
        source = sample_source()
        first = gi.inventory_git(source)
        second = gi.inventory_git(source)

        keys = [item["key"] for item in first["catalog"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(keys, [item["key"] for item in second["catalog"]])
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual(first["totals"]["objects"], 4)
        # refs/heads/main appears in both loose refs and packed-refs.
        main_refs = [item for item in first["refs"] if item["name"] == "refs/heads/main"]
        self.assertEqual(len(main_refs), 1)
        self.assertEqual(sorted(main_refs[0]["sources"]), ["packed-refs", "refs"])
        self.assertEqual(first["totals"]["refs"], 4)

    def test_per_field_provenance_present(self):
        report = gi.inventory_git(sample_source())
        for item in report["catalog"]:
            self.assertIsInstance(item["provenance"], dict)
            self.assertTrue(item["provenance"])
            self.assertTrue(all(isinstance(value, str) for value in item["provenance"].values()))
            self.assertIn("identity", item)
        blob = next(item for item in report["objects"] if item["object_type"] == "blob")
        self.assertEqual(blob["provenance"]["oid"], f"objects[{blob['oid']}]")
        self.assertTrue(
            blob["provenance"]["object_type"].endswith(":header")
            or blob["provenance"]["object_type"] == "read_loose_object"
        )

    def test_input_is_not_mutated(self):
        source = sample_source()
        snapshot = copy.deepcopy(source)
        report = gi.inventory_git(source)
        self.assertEqual(source, snapshot)
        self.assertTrue(report["valid"])

    def test_malformed_object_is_reported_not_raised(self):
        source = sample_source()
        bad_oid = "1" * 40
        source["objects"][bad_oid] = b"this is not a git object"
        report = gi.inventory_git(source)
        self.assertFalse(report["valid"])
        codes = {item["code"] for item in report["issues"]}
        self.assertIn("OBJECT_HEADER_MALFORMED", codes)
        bad = next(item for item in report["catalog"] if item["oid"] == bad_oid)
        self.assertIn("OBJECT_TYPE_UNKNOWN", bad["reason_codes"])

    def test_conflicting_ref_targets_are_not_guessed(self):
        source = sample_source()
        commit_oid, _ = loose_object("commit", b"tree abc\n")
        tag_oid, _ = loose_object("tag", b"object " + commit_oid.encode() + b"\n")
        source["refs"]["refs/tags/v1"] = commit_oid
        source["packed_refs"] = f"{tag_oid} refs/tags/v1\n"
        report = gi.inventory_git(source)
        codes = {item["code"] for item in report["issues"]}
        self.assertIn("REF_CONFLICTING_TARGETS", codes)
        record = next(item for item in report["refs"] if item["name"] == "refs/tags/v1")
        self.assertEqual(sorted(record["targets"]), sorted([commit_oid, tag_oid]))
        self.assertIn("LOOSE_REF_WINS", record["reason_codes"])

    def test_symbolic_ref_has_reason_code(self):
        report = gi.inventory_git(sample_source())
        head = next(item for item in report["refs"] if item["name"] == "HEAD")
        self.assertTrue(head["symbolic"])
        self.assertIn("REF_SYMBOLIC_TARGET", head["reason_codes"])

    def test_pack_index_objects_are_linked_to_loose_objects(self):
        blob_oid, blob_raw = loose_object("blob", b"packed but also loose")
        other_oid, _ = loose_object("blob", b"packed only")
        source = {
            "root": None,
            "objects": {blob_oid: blob_raw},
            "refs": {},
            "packed_refs": None,
            "packs": {"pack-v2.idx": pack_index([blob_oid, other_oid])},
        }
        report = gi.inventory_git(source)
        self.assertTrue(report["valid"])
        pack = report["packs"][0]
        self.assertIn("PACK_INDEX_READ", pack["reason_codes"])
        self.assertEqual(pack["object_ids"], sorted([blob_oid, other_oid]))
        blob = report["objects"][0]
        self.assertIn("pack:pack-v2.idx", blob["provenance"])
        self.assertIn("OBJECT_IN_PACK", blob["reason_codes"])
        codes = {item["code"] for item in report["notes"]}
        self.assertIn("PACK_OBJECT_NOT_EXPORTED", codes)

        index = gi.index_git(report)["index"]
        self.assertIn("read_pack_index(packs[pack-v2.idx])", index["by_source"])
        self.assertEqual(
            index["by_source"]["read_pack_index(packs[pack-v2.idx])"],
            sorted([f"object:{blob_oid}", "pack:pack-v2.idx"]),
        )
        self.assertEqual(gi.query_git_index(index, oid=other_oid), [])

    def test_oversized_source_raises_limit_error(self):
        source = sample_source()
        oid, raw = loose_object("blob", b"x")
        source["objects"] = {f"{index:040x}": raw for index in range(gi.MAX_OBJECTS + 1)}
        with self.assertRaises(gi.GitLimitError):
            gi.inventory_git(source)
        self.assertEqual(oid, hashlib.sha1(b"blob 1\0x").hexdigest())

    def test_filesystem_source_is_read_only(self):
        oid, raw = loose_object("blob", b"filesystem fixture")
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / ".git"
            object_dir = git_dir / "objects" / oid[:2]
            object_dir.mkdir(parents=True)
            (object_dir / oid[2:]).write_bytes(raw)
            refs_dir = git_dir / "refs" / "heads"
            refs_dir.mkdir(parents=True)
            (refs_dir / "main").write_text(oid + "\n")
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n")
            (git_dir / "packed-refs").write_text(f"{oid} refs/tags/v1\n")
            before = {path.relative_to(git_dir): path.read_bytes() for path in git_dir.rglob("*") if path.is_file()}

            report = gi.inventory_git(str(git_dir))

            after = {path.relative_to(git_dir): path.read_bytes() for path in git_dir.rglob("*") if path.is_file()}
            self.assertEqual(before, after)
            self.assertTrue(report["valid"])
            self.assertEqual(report["totals"]["objects"], 1)
            self.assertEqual(report["totals"]["refs"], 3)

    def test_invalid_argument_types_raise(self):
        with self.assertRaises((TypeError, ValueError)):
            gi.inventory_git(None)
        with self.assertRaises((TypeError, ValueError)):
            gi.inventory_git(b"not a source")
        with self.assertRaises((TypeError, ValueError)):
            gi.inventory_git(123)


class ClassifyGitTests(unittest.TestCase):
    def test_categories_and_reason_codes_are_deterministic(self):
        source = sample_source()
        first = gi.classify_git(source)
        second = gi.classify_git(source)
        self.assertEqual(first.as_dict(), second.as_dict())
        categories = {row["category"] for row in first["categories"]}
        self.assertTrue({"commit", "tree", "blob", "tag", "ref", "pack"} <= categories)
        for row in first["categories"]:
            self.assertIn(row["category"], gi.CATEGORIES)
            self.assertTrue(row["reason_code"])
            self.assertTrue(row["reason_codes"])
        self.assertEqual(first["counts"]["commit"], 1)
        self.assertEqual(first["counts"]["blob"], 1)
        self.assertEqual(first["counts"]["tree"], 1)
        self.assertEqual(first["counts"]["tag"], 1)
        self.assertEqual(first["counts"]["pack"], 1)
        self.assertEqual(first["counts"]["ref"], 4)
        tag_ref = next(row for row in first["categories"] if row["ref"] == "refs/tags/v1")
        self.assertEqual(tag_ref["category"], "ref")
        self.assertEqual(tag_ref["detail"], "tag")

    def test_input_order_does_not_change_output(self):
        source = sample_source()
        first = gi.classify_git(source)
        shuffled = copy.deepcopy(source)
        shuffled["objects"] = dict(reversed(list(shuffled["objects"].items())))
        shuffled["refs"] = dict(reversed(list(shuffled["refs"].items())))
        second = gi.classify_git(shuffled)
        self.assertEqual(first.as_dict(), second.as_dict())

    def test_classify_accepts_an_inventory_report(self):
        inventory = gi.inventory_git(sample_source())
        from_report = gi.classify_git(inventory)
        from_source = gi.classify_git(sample_source())
        self.assertEqual(from_report.as_dict(), from_source.as_dict())

    def test_unknown_category_only_for_malformed_records(self):
        source = sample_source()
        source["objects"]["f" * 40] = b"\x00garbage"
        report = gi.classify_git(source)
        unknown = [row for row in report["categories"] if row["category"] == "unknown"]
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0]["reason_code"], "OBJECT_TYPE_UNKNOWN")


class IndexGitTests(unittest.TestCase):
    def test_index_is_serializable_and_queryable(self):
        report = gi.index_git(sample_source())
        payload = json.dumps(report.as_dict(), sort_keys=True)
        self.assertIsInstance(payload, str)
        self.assertIn("by_oid", report["index"])
        self.assertIn("by_ref", report["index"])

        blob_oid, _ = loose_object("blob", b"hello world")
        rows = gi.query_git_index(report, oid=blob_oid)
        self.assertEqual([row["key"] for row in rows], [f"object:{blob_oid}"])

        rows = gi.query_git_index(report, category="ref")
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(row["category"] == "ref" for row in rows))

        rows = gi.query_git_index(report, ref="HEAD")
        self.assertEqual([row["key"] for row in rows], ["ref:HEAD"])
        rows = gi.query_git_index(report, ref="ref:HEAD")
        self.assertEqual([row["key"] for row in rows], ["ref:HEAD"])

        rows = gi.query_git_index(report, source="packed-refs")
        self.assertTrue(rows)

        rows = gi.query_git_index(report, oid=blob_oid, category="ref")
        self.assertEqual(rows, [])

    def test_index_links_objects_to_ref_targets(self):
        source = sample_source()
        commit_oid, _ = loose_object("commit", b"tree abc\npayload\n")
        report = gi.index_git(source)
        linked = report["index"]["by_oid"][commit_oid]
        self.assertIn(f"object:{commit_oid}", linked)
        self.assertIn("ref:refs/heads/main", linked)
        self.assertIn("ref:refs/remotes/origin/main", linked)
        self.assertIn("ref:refs/heads/main", report["index"]["by_ref"]["refs/heads/main"])

    def test_index_accepts_inventory_and_classification(self):
        inventory = gi.inventory_git(sample_source())
        classification = gi.classify_git(inventory)
        expected = gi.index_git(sample_source()).as_dict()
        self.assertEqual(gi.index_git(inventory).as_dict(), expected)
        self.assertEqual(gi.index_git(classification).as_dict(), expected)

    def test_query_rejects_invalid_index(self):
        with self.assertRaises((TypeError, ValueError)):
            gi.query_git_index({"not": "an index"})
        with self.assertRaises((TypeError, ValueError)):
            gi.query_git_index(gi.index_git(sample_source()), oid=123)

    def test_no_sql_or_db_dependency(self):
        source = inspect.getsource(gi)
        lowered = source.lower()
        self.assertNotIn("import sqlite3", lowered)
        self.assertNotIn("from .db", lowered)
        self.assertNotIn("import db", lowered)
        self.assertNotIn("create table", lowered)

    def test_no_people_or_username_fields(self):
        report = gi.index_git(sample_source())
        text = json.dumps(report.as_dict()).lower()
        for forbidden in ("author", "committer", "username", "person", "email"):
            self.assertNotIn(forbidden, text)

    def test_contract_result_conversion_is_optional(self):
        report = gi.inventory_git(sample_source())
        converted = report.to_result()
        self.assertIsNotNone(converted)
        if gi.Result is not None:
            self.assertIsInstance(converted, gi.Result)
        try:
            self.assertEqual(converted.valid, True)
        except AttributeError:
            self.assertEqual(converted["valid"], True)


if __name__ == "__main__":
    unittest.main()
