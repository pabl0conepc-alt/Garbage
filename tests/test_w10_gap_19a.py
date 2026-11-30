"""W10 close-the-gaps audit for the G-0901..G-0917 block (W3-19A).

Documentation, offline boundary and non-goals are checked for every ID; the
last five tests reproduce defects found in ``hunt_timeline`` and lock in the
fixes. Everything is synthetic and in memory: no files, processes, sockets or
external services are touched.
"""

import ast
import unittest
from pathlib import Path

from garbage_intel import hunt_notebook as hn
from garbage_intel import hunt_timeline as ht

ROOT = Path(__file__).resolve().parents[1]
IDS = tuple(f"G-{number:04d}" for number in range(901, 918))
FORBIDDEN_IMPORTS = {
    "socket",
    "subprocess",
    "http",
    "urllib",
    "requests",
    "sqlite3",
    "asyncio",
    "multiprocessing",
}


def ev(event_id, source, timestamp, **fields):
    return ht.event(event_id, source, timestamp, **fields)


def _source(module):
    return (ROOT / "garbage_intel" / f"{module.__name__.rsplit('.', 1)[-1]}.py").read_text(
        encoding="utf-8"
    )


class AuditTests(unittest.TestCase):
    def test_docs_cover_every_id_of_the_block(self):
        docs = (
            (ROOT / "docs" / "HUNT_NOTEBOOK.md").read_text(encoding="utf-8"),
            (ROOT / "docs" / "W3_19A.md").read_text(encoding="utf-8"),
        )
        joined = "\n".join(docs)
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, joined)
        for api in ("HuntSession", "replay_query", "hash_file", "dataset_manifest"):
            self.assertIn(api, docs[0])
        for api in (
            "compare_hypothesis",
            "group_by_context",
            "render_timeline",
            "normalize_utc",
            "detect_clock_skew",
            "create_offset_layer",
            "uncertainty_interval",
            "process_sequences",
            "split_process_instances",
            "correlate_network_process",
            "absence_query",
            "coverage_gap_report",
            "sliding_window_counts",
        ):
            with self.subTest(api=api):
                self.assertIn(api, docs[1])

    def test_public_api_docstrings_cite_their_ids(self):
        notebook = _source(hn)
        timeline = _source(ht)
        expected = {
            "class HuntSession": "G-0901",
            "def new_session(": "G-0901",
            "def add_query(": "G-0901",
            "class HuntReplay": "G-0902",
            "def replay_query(": "G-0902",
            "class HuntFile": "G-0903",
            "def hash_file(": "G-0903",
            "def add_dataset_file(": "G-0903",
            "def dataset_manifest(": "G-0903",
            "def compare_hypothesis(": "G-0904",
            "def group_by_context(": "G-0906",
            "def render_timeline(": "G-0907",
            "def normalize_utc(": "G-0908",
            "def detect_clock_skew(": "G-0909",
            "def create_offset_layer(": "G-0910",
            "def uncertainty_interval(": "G-0911",
            "def process_sequences(": "G-0912",
            "def split_process_instances(": "G-0913",
            "def correlate_network_process(": "G-0914",
            "def absence_query(": "G-0915",
            "def coverage_gap_report(": "G-0916",
            "def sliding_window_counts(": "G-0917",
        }
        for source, items in ((notebook, list(expected.items())[:9]), (timeline, list(expected.items())[9:])):
            for marker, identifier in items:
                with self.subTest(marker=marker):
                    pos = source.index(marker)
                    tail = source[pos : pos + 900]
                    self.assertIn(identifier, tail)

    def test_modules_stay_offline_and_never_execute_query_text(self):
        for module in (hn, ht):
            source = _source(module)
            tree = ast.parse(source)
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".", 1)[0])
            with self.subTest(module=module.__name__):
                self.assertFalse(imports & FORBIDDEN_IMPORTS)
                self.assertNotIn("eval(", source)
                self.assertNotIn("exec(", source)
        # hunt_timeline does not touch the filesystem at all; the notebook only
        # hashes local paths in hash_file(), which is its documented boundary.
        self.assertNotIn("open(", _source(ht))
        tree = ast.parse(_source(hn))
        open_lines = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
        ]
        self.assertEqual(len(open_lines), 1)
        hash_file = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "hash_file"
        )
        self.assertTrue(hash_file.lineno <= open_lines[0] <= hash_file.end_lineno)

    def test_non_goals_are_preserved(self):
        events = [ev("e", "auth", "2024-03-01T00:10:00Z", user="root")]
        coverage = ht.SourceCoverage(
            "auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", False
        )
        window = ("2024-03-01T00:20:00Z", "2024-03-01T00:30:00Z")
        result = ht.absence_query(events, coverage, window, lambda item: True)
        self.assertFalse(result["allowed"])
        self.assertNotEqual(result["classification"], "not_observed")
        skew = ht.detect_clock_skew(
            [ev("a", "a", "2024-03-01T00:00:05Z"), ev("b", "b", "2024-03-01T00:00:00Z")],
            [("a", "b"), ("a", "b")],
        )
        self.assertIn("relative only", skew["estimates"][0]["reason"])
        self.assertEqual(ht.compare_hypothesis("h", [ht.Evidence("no", "contradicts")], conclusion="yes")["verdict"], "contradicted")

        session = hn.new_session("t", "h", dataset=[{"path": "/log", "sha256": "0" * 64, "size": 4}])
        query = hn.add_query(session, "inert text")
        session.dataset.append(hn.HuntFile("/log", "1" * 64, 4))
        calls = []
        replay = hn.replay_query(session, query.query_id, lambda q, d: calls.append(1))
        self.assertEqual(calls, [])
        self.assertFalse(replay.same_dataset)

    def test_g_0901_0902_0903_nominal_flow(self):
        session = hn.new_session(
            "Investigação",
            "Hipótese",
            dataset=[{"path": "/logs/a.log", "sha256": "a" * 64, "size": 12}],
        )
        self.assertEqual(len(session.queries), 0)
        query = hn.add_query(session, "conte linhas")
        self.assertEqual(query.statement, "conte linhas")
        calls = []

        def executor(q, dataset):
            calls.append((q.query_id, tuple(item.path for item in dataset)))
            return {"count": len(dataset)}

        replay = hn.replay_query(session, query.query_id, executor)
        self.assertTrue(replay.ok and replay.same_dataset)
        self.assertEqual(calls, [(query.query_id, ("/logs/a.log",))])
        manifest = hn.dataset_manifest(session)
        self.assertEqual(manifest["total_size"], 12)
        self.assertEqual(len(manifest["digest"]), 64)


class RegressionTests(unittest.TestCase):
    def test_g_0907_0910_timeline_uses_corrected_time_for_order_and_display(self):
        events = [
            ev("a", "host-a", "2024-03-01T00:00:10Z"),
            ev("b", "host-b", "2024-03-01T00:00:12Z"),
        ]
        layer = ht.create_offset_layer(events, {"host-a": 5.0})
        timeline = ht.render_timeline(events, layer=layer)
        self.assertEqual([row["event_id"] for row in timeline["events"]], ["b", "a"])
        first, second = timeline["events"]
        self.assertEqual(first["display_utc"], "2024-03-01T00:00:12.000000Z")
        self.assertEqual(first["display"], "2024-03-01T00:00:12Z")
        self.assertEqual(second["display_utc"], "2024-03-01T00:00:15.000000Z")
        self.assertEqual(second["display"], "2024-03-01T00:00:15Z")
        self.assertEqual(second["utc"], "2024-03-01T00:00:10.000000Z")
        uncorrected = ht.render_timeline(events)
        self.assertEqual([row["event_id"] for row in uncorrected["events"]], ["a", "b"])

    def test_g_0914_matched_keys_survive_transitive_merge(self):
        events = [
            ev("p1", "s1", "2024-03-01T00:00:00Z", kind="process", pid=10, host="h1"),
            ev("n1", "fw", "2024-03-01T00:00:01Z", kind="network", pid=10, host="h1", flow_id="f2"),
            ev("p2", "s2", "2024-03-01T00:00:02Z", kind="process", flow_id="f2", host="h1"),
            ev("n2", "fw", "2024-03-01T00:00:03Z", kind="network", flow_id="f2", host="h1"),
        ]
        result = ht.correlate_network_process(events)
        self.assertEqual(result["count"], 1)
        group = result["groups"][0]
        self.assertEqual(group["process_event_ids"], ("p1", "p2"))
        self.assertEqual(group["network_event_ids"], ("n1", "n2"))
        self.assertEqual(group["matched_on"], ["flow|h1|f2", "pid|h1|10"])

    def test_g_0909_skipped_pair_identifies_the_unknown_timestamp(self):
        events = [
            ev("known", "host-a", "2024-03-01T00:00:05Z"),
            ev("unknown", "host-b", "2024-03-01T00:00:00"),
        ]
        result = ht.detect_clock_skew(events, [("known", "unknown")])
        self.assertEqual(result["pairs"], [])
        self.assertEqual(result["estimates"], [])
        self.assertEqual(result["skipped"][0]["unknown_event_id"], "unknown")
        self.assertEqual(result["skipped"][0]["reason"], "timestamp timezone unknown")

    def test_g_0916_no_false_truncation_at_exact_report_limit(self):
        coverage = ht.SourceCoverage(
            "auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", True
        )
        window = ("2024-03-01T00:00:00Z", "2024-03-01T00:01:00Z")
        exact = ht.coverage_gap_report([], [coverage], [window, window], lambda item: False, max_reports=2)
        self.assertEqual(exact["count"], 2)
        self.assertFalse(exact["truncated"])
        extra = ht.coverage_gap_report(
            [], [coverage], [window, window, window], lambda item: False, max_reports=2
        )
        self.assertEqual(extra["count"], 2)
        self.assertTrue(extra["truncated"])

    def test_g_0906_0912_0913_group_limit_is_enforced(self):
        events = [ev(f"e{i}", "src", "2024-03-01T00:00:00Z", pid=i) for i in range(ht.MAX_GROUPS + 1)]
        with self.assertRaises(ValueError):
            ht.group_by_context(events, dimensions=("process",))
        with self.assertRaises(ValueError):
            ht.process_sequences(events)
        with self.assertRaises(ValueError):
            ht.split_process_instances(events)


if __name__ == "__main__":
    unittest.main()
