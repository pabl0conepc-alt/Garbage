"""Edge cases of the local hunting notebook (G-0901/0902/0903).

Complements ``test_hunt_notebook.py`` with streaming/missing-file hashing,
strict JSON validation, inert-query limits and replay error serialisation.
The notebook never executes query text; executors below are local callables.
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import hunt_notebook as hn


class HashFileEdgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_hash_file_streams_across_chunk_boundaries(self):
        path = self.root / "large.log"
        payload = b"x" * (1024 * 1024) + b"tail\n"
        path.write_bytes(payload)
        item = hn.hash_file(path)
        self.assertEqual(item.size, len(payload))
        self.assertEqual(item.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(item.path, str(path))

    def test_hash_file_propagates_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            hn.hash_file(self.root / "absent.log")

    def test_content_change_invalidates_the_dataset_digest(self):
        path = self.root / "auth.log"
        path.write_bytes(b"before")
        session = hn.new_session("title", "hypothesis", dataset=[path])
        original = hn.dataset_manifest(session)["digest"]
        query = hn.add_query(session, "count lines")
        path.write_bytes(b"after")
        hn.add_dataset_file(session, path)
        changed = hn.dataset_manifest(session)["digest"]
        self.assertNotEqual(original, changed)
        replay = hn.replay_query(session, query.query_id, lambda q, d: {"count": len(d)})
        self.assertFalse(replay.same_dataset)
        self.assertIn(original, replay.error)
        self.assertIn(changed, replay.error)


class ValidationEdgeTests(unittest.TestCase):
    def test_dataset_accepts_mixed_entries_and_normalises_digests(self):
        explicit = hn.HuntFile("a.log", "A" * 64, 3)
        session = hn.new_session(
            "title",
            "hypothesis",
            dataset=[explicit, {"path": "b.log", "sha256": "B" * 64, "size": 7}],
        )
        self.assertEqual([item.sha256 for item in session.dataset], ["a" * 64, "b" * 64])
        self.assertEqual([item.size for item in session.dataset], [3, 7])
        self.assertEqual(len(hn.dataset_manifest(session)["digest"]), 64)

    def test_dataset_entries_reject_invalid_hashes_sizes_and_paths(self):
        invalid = (
            {"path": "a", "sha256": "abc", "size": 1},
            {"path": "a", "sha256": "0" * 64, "size": True},
            {"path": "a", "sha256": "0" * 64, "size": -1},
            {"path": "", "sha256": "0" * 64, "size": 1},
            {"path": "x" * (hn.MAX_NAME + 1), "sha256": "0" * 64, "size": 1},
            {"path": 42, "sha256": "0" * 64, "size": 1},
        )
        for item in invalid:
            with self.subTest(item=str(item)[:50]):
                with self.assertRaises((TypeError, ValueError)):
                    hn.new_session("t", "h", dataset=[item])

    def test_hunt_query_validates_identifier_statement_note_and_digest(self):
        valid = dict(query_id="q", statement="select 1", dataset_digest="0" * 64)
        for change, error in (
            ({"dataset_digest": "abc"}, ValueError),
            ({"dataset_digest": "A" * 64}, ValueError),
            ({"statement": 123}, TypeError),
            ({"note": 123}, TypeError),
            ({"note": "x" * (hn.MAX_NOTE + 1)}, ValueError),
            ({"statement": "x" * (hn.MAX_STATEMENT + 1)}, ValueError),
        ):
            with self.subTest(change=str(change)[:40]), self.assertRaises(error):
                hn.HuntQuery(**{**valid, **change})


class NotebookJsonEdgeTests(unittest.TestCase):
    def setUp(self):
        self.session = hn.new_session("title", "hypothesis", dataset=[])

    def test_from_json_accepts_bytes_but_rejects_invalid_utf8(self):
        raw = self.session.to_json()
        self.assertEqual(hn.HuntSession.from_json(raw.encode("utf-8")), self.session)
        with self.assertRaisesRegex(ValueError, "not UTF-8"):
            hn.HuntSession.from_json(b"\xff\xfe\x00")

    def test_to_json_carries_version_and_stable_keys(self):
        payload = json.loads(self.session.to_json())
        self.assertEqual(payload["version"], hn.VERSION)
        self.assertEqual(
            sorted(payload),
            sorted(["version", "session_id", "title", "hypothesis", "created_at",
                    "dataset", "queries", "replays", "conclusion"]),
        )

    def test_from_json_rejects_unsupported_or_malformed_payloads(self):
        raw = json.loads(self.session.to_json())
        cases = (
            ("[]", ValueError),                                   # not an object
            (json.dumps({"title": "x"}), ValueError),             # no version
            (json.dumps({**raw, "version": hn.VERSION + 1}), ValueError),
            (json.dumps({**raw, "dataset": {"path": "a"}}), ValueError),
            (json.dumps({**raw, "dataset": ["not an object"]}), ValueError),
            (json.dumps({**raw, "queries": "no"}), ValueError),
            (json.dumps({**raw, "replays": [1]}), ValueError),
            (json.dumps({**raw, "session_id": None}), TypeError),
            (json.dumps({**raw, "conclusion": "x" * (hn.MAX_CONCLUSION + 1)}), ValueError),
        )
        for text, error in cases:
            with self.subTest(text=text[:60]), self.assertRaises(error):
                hn.HuntSession.from_json(text)


class ReplayEdgeTests(unittest.TestCase):
    def setUp(self):
        self.session = hn.new_session("title", "hypothesis", dataset=[])
        self.query = hn.add_query(self.session, "count lines")

    def test_non_serializable_result_is_recorded_as_a_failure(self):
        replay = hn.replay_query(self.session, self.query.query_id, lambda q, d: {1, 2})
        self.assertFalse(replay.ok)
        self.assertIsNone(replay.result)
        self.assertTrue(replay.same_dataset)
        self.assertIn("TypeError", replay.error)

    def test_long_executor_error_is_bounded(self):
        replay = hn.replay_query(
            self.session,
            self.query.query_id,
            lambda q, d: (_ for _ in ()).throw(ValueError("z" * 2000)),
        )
        self.assertFalse(replay.ok)
        self.assertEqual(len(replay.error), hn.MAX_ERROR)
        self.assertTrue(replay.error.startswith("ValueError"))

    def test_nested_unicode_result_is_preserved(self):
        expected = {"linhas": ["α", "β", {"n": 3}], "vazio": None}
        replay = hn.replay_query(self.session, self.query.query_id, lambda q, d: expected)
        self.assertTrue(replay.ok)
        self.assertEqual(replay.result, expected)
        loaded = hn.HuntSession.from_json(self.session.to_json())
        self.assertEqual(loaded.replays[0].result, expected)


if __name__ == "__main__":
    unittest.main()
