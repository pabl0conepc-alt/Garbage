"""Local hunting notebook: hypothesis, queries, dataset and replay (G-0901..0903)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import hunt_notebook as hn


class NotebookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.logs = []
        for name, body in (("auth.log", b"failed password for root\n" * 3),
                           ("proxy.log", b"GET /admin HTTP/1.1\n")):
            path = self.dir / name
            path.write_bytes(body)
            self.logs.append(path)
        self.session = hn.new_session(
            "Porta 22",
            "Hipótese: há tentativas de acesso ao admin vindas do proxy.",
            dataset=self.logs,
            conclusion="",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def query(self, statement="conte quantas linhas contêm 'failed password'", **kwargs):
        return hn.add_query(self.session, statement, "contagem simples", **kwargs)

    def test_session_records_hypothesis_dataset_and_conclusion(self):
        self.assertEqual(self.session.hypothesis, "Hipótese: há tentativas de acesso ao admin vindas do proxy.")
        self.assertEqual(len(self.session.dataset), 2)
        self.assertEqual({item.path for item in self.session.dataset}, {str(p) for p in self.logs})
        self.assertEqual(self.session.conclusion, "")
        self.assertTrue(self.session.session_id)
        self.assertTrue(self.session.created_at.endswith("Z"))
        with self.assertRaises(ValueError):
            hn.new_session("", "hipótese")
        with self.assertRaises(ValueError):
            hn.new_session("t", "")
        with self.assertRaises(ValueError):
            hn.new_session("t", "h", conclusion="x" * (hn.MAX_CONCLUSION + 1))

    def test_dataset_manifest_has_hash_size_and_stable_digest(self):
        manifest = hn.dataset_manifest(self.session)
        self.assertEqual(manifest["count"], 2)
        self.assertEqual(manifest["total_size"], sum(len(p.read_bytes()) for p in self.logs))
        by_path = {item["path"]: item for item in manifest["files"]}
        self.assertEqual(by_path[str(self.logs[0])]["sha256"],
                         hashlib.sha256(self.logs[0].read_bytes()).hexdigest())
        self.assertEqual(by_path[str(self.logs[0])]["size"], len(self.logs[0].read_bytes()))
        self.assertEqual(len(manifest["digest"]), 64)

        shuffled = hn.new_session("Porta 22", "h", dataset=reversed(self.session.dataset))
        self.assertEqual(hn.dataset_manifest(shuffled)["digest"], manifest["digest"])

    def test_dataset_validation(self):
        with self.assertRaises(ValueError):
            hn.HuntFile("a.log", "abc", 1)
        with self.assertRaises(ValueError):
            hn.HuntFile("a.log", "0" * 64, -1)
        with self.assertRaises(ValueError):
            hn.HuntFile("", "0" * 64, 1)
        with self.assertRaises(TypeError):
            hn.new_session("t", "h", dataset=[123])

    def test_query_is_inert_text_with_dataset_snapshot(self):
        query = self.query("DROP TABLE evidence; SELECT 1")
        self.assertEqual(query.statement, "DROP TABLE evidence; SELECT 1")
        self.assertEqual(query.dataset_digest, hn.dataset_manifest(self.session)["digest"])
        self.assertEqual(query.note, "contagem simples")
        self.assertEqual(len(self.session.queries), 1)
        with self.assertRaises(ValueError):
            hn.add_query(self.session, "   ")
        with self.assertRaises(ValueError):
            hn.add_query(self.session, "x" * (hn.MAX_STATEMENT + 1))

    def test_replay_runs_operator_callable_on_same_dataset(self):
        query = self.query()
        seen = []

        def executor(q, dataset):
            seen.append((q.query_id, list(dataset)))
            return {"matches": sum(item.size for item in dataset), "text": q.statement}

        first = hn.replay_query(self.session, query.query_id, executor)
        second = hn.replay_query(self.session, query.query_id, executor)
        self.assertTrue(first.ok)
        self.assertEqual(first.error, "")
        self.assertTrue(first.same_dataset)
        self.assertEqual(first.result, second.result)
        self.assertEqual(first.result["matches"], sum(len(p.read_bytes()) for p in self.logs))
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0][0], query.query_id)
        self.assertEqual([item.path for item in seen[0][1]], [item.path for item in self.session.dataset])
        self.assertEqual(len(self.session.replays), 2)

    def test_replay_refuses_changed_dataset_without_calling_executor(self):
        query = self.query()
        calls = []
        new_log = self.dir / "new.log"
        new_log.write_bytes(b"new")
        hn.add_dataset_file(self.session, new_log)

        def executor(q, dataset):
            calls.append(1)
            return {"n": len(dataset)}

        replay = hn.replay_query(self.session, query.query_id, executor)
        self.assertFalse(replay.ok)
        self.assertFalse(replay.same_dataset)
        self.assertIn("dataset changed", replay.error)
        self.assertIsNone(replay.result)
        self.assertEqual(calls, [])
        self.assertEqual(len(self.session.replays), 1)

    def test_replay_records_executor_failure_and_bad_output(self):
        query = self.query()

        def boom(q, dataset):
            raise RuntimeError("o log está corrompido")

        failed = hn.replay_query(self.session, query.query_id, boom)
        self.assertFalse(failed.ok)
        self.assertIn("RuntimeError: o log está corrompido", failed.error)
        self.assertTrue(failed.same_dataset)

        huge = hn.replay_query(self.session, query.query_id, lambda q, d: "x" * (hn.MAX_RESULT_BYTES + 1))
        self.assertFalse(huge.ok)
        self.assertIn("exceeds", huge.error)

        nan = hn.replay_query(self.session, query.query_id, lambda q, d: float("nan"))
        self.assertFalse(nan.ok)
        self.assertEqual(len(self.session.replays), 3)

    def test_replay_argument_validation(self):
        query = self.query()
        with self.assertRaises(ValueError):
            hn.replay_query(self.session, "inexistente", lambda q, d: {})
        with self.assertRaises(TypeError):
            hn.replay_query(self.session, query.query_id, "SELECT 1")
        self.assertEqual(self.session.replays, [])

    def test_json_round_trip_preserves_notebook(self):
        query = self.query()
        hn.replay_query(self.session, query.query_id, lambda q, d: {"ok": True})
        self.session.conclusion = "Hipótese confirmada: 3 tentativas."
        raw = self.session.to_json()
        loaded = hn.HuntSession.from_json(raw)

        self.assertEqual(loaded, self.session)
        self.assertEqual(hn.dataset_manifest(loaded)["digest"], hn.dataset_manifest(self.session)["digest"])
        self.assertEqual(len(loaded.replays), 1)
        self.assertTrue(loaded.replays[0].ok)
        self.assertEqual(loaded.conclusion, "Hipótese confirmada: 3 tentativas.")

        replay = hn.replay_query(loaded, query.query_id, lambda q, d: {"ok": True})
        self.assertTrue(replay.ok)

        with self.assertRaises(ValueError):
            hn.HuntSession.from_json("{" )
        with self.assertRaises(ValueError):
            hn.HuntSession.from_json(json.dumps({"version": 99}))
        with self.assertRaises(TypeError):
            hn.HuntSession.from_json(123)
        tampered = json.loads(raw)
        tampered["dataset"][0]["sha256"] = "0" * 64
        edited = hn.HuntSession.from_json(json.dumps(tampered))
        blocked = hn.replay_query(edited, query.query_id, lambda q, d: {"ok": True})
        self.assertFalse(blocked.same_dataset)
        self.assertFalse(blocked.ok)


if __name__ == "__main__":
    unittest.main()
