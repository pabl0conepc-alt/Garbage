"""Tests for garbage_intel.runtime_reliability (G-1153..G-1165)."""

import itertools
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from garbage_intel import runtime_reliability as rr


class BudgetTests(unittest.TestCase):
    def test_budget_counts_units_before_work(self):
        budget = rr.WorkBudget(max_units=5, name="scanner")
        budget.request(3)
        budget.request(2)
        self.assertEqual(budget.remaining, 0)
        with self.assertRaises(rr.BudgetExceeded) as caught:
            budget.request()
        self.assertEqual((caught.exception.kind, caught.exception.value, caught.exception.limit), ("work", 6, 5))

    def test_cancellation_is_observed_before_and_after_accounting(self):
        budget = rr.WorkBudget(max_units=10)
        budget.cancel()
        with self.assertRaises(rr.JobCancelled):
            budget.request()
        fresh = rr.WorkBudget(max_units=10)
        fresh.cancel()
        with self.assertRaises(rr.JobCancelled):
            fresh.request(1)
        self.assertTrue(fresh.cancelled)

    def test_budget_rejects_invalid_configuration(self):
        with self.assertRaises(rr.ReliabilityError):
            rr.WorkBudget(max_units=0)
        with self.assertRaises(rr.ReliabilityError):
            rr.WorkBudget(max_units=3).request(0)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_store_roundtrip_and_atomic_replace(self):
        store = rr.CheckpointStore(self.directory / "checkpoints")
        store.save("job-1", {"offset": 12, "items": 2})
        store.save("job-1", {"offset": 24, "items": 4})
        self.assertEqual(store.load("job-1"), {"offset": 24, "items": 4})
        self.assertTrue(store.clear("job-1"))
        self.assertIsNone(store.load("job-1"))
        self.assertFalse(store.clear("job-1"))

    def test_store_rejects_path_traversal_keys_and_corrupt_files(self):
        store = rr.CheckpointStore(self.directory / "checkpoints")
        with self.assertRaises(rr.ReliabilityError):
            store.save("../escape", {"offset": 1})
        store.save("job-2", {"offset": 1})
        store.path_for("job-2").write_text("{broken", encoding="utf-8")
        self.assertIsNone(store.load("job-2"))

    def test_lines_resume_from_byte_offset_without_duplicates(self):
        source = self.directory / "lines.jsonl"
        source.write_text("".join(f"line-{index}\n" for index in range(10)), encoding="utf-8")
        store = rr.CheckpointStore(self.directory / "checkpoints")
        commits = []
        iterator = rr.checkpointed_lines(
            source, every=2, on_commit=commits.append
        )
        first = list(itertools.islice(iterator, 3))
        self.assertEqual([text.strip() for text, _ in first], [f"line-{index}" for index in range(3)])
        store.save("job-3", first[-1][1])
        self.assertEqual(commits[0]["items"], 2)

        checkpoint = store.load("job-3")
        resumed = list(
            rr.checkpointed_lines(source, checkpoint=checkpoint, every=2)
        )
        self.assertEqual(
            [text.strip() for text, _ in resumed], [f"line-{index}" for index in range(3, 10)]
        )
        self.assertEqual(resumed[-1][1]["offset"], source.stat().st_size)

    def test_line_reader_honours_budget_and_probe(self):
        source = self.directory / "lines.jsonl"
        source.write_text("a\nb\nc\n", encoding="utf-8")
        with self.assertRaises(rr.BudgetExceeded):
            list(rr.checkpointed_lines(source, every=10, budget=rr.WorkBudget(max_units=2)))
        with self.assertRaises(rr.JobCancelled):
            list(rr.checkpointed_lines(source, every=10, probe=lambda: True))


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "queue.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_enqueue_claim_complete_survives_queue_recreation(self):
        queue = rr.JobQueue(self.path)
        job = queue.enqueue("parse", {"file": "synthetic.jsonl"})
        self.assertEqual(job["state"], "queued")
        self.assertEqual(job["payload"], {"file": "synthetic.jsonl"})

        # A fresh object simulates the queue being reopened after a restart.
        reopened = rr.JobQueue(self.path)
        claimed = reopened.claim("worker-1", now=100.0)
        self.assertEqual(claimed["id"], job["id"])
        self.assertEqual(claimed["state"], "running")
        self.assertEqual(claimed["attempts"], 1)
        self.assertIsNone(reopened.claim("worker-2", now=100.0))

        renewed = reopened.heartbeat(claimed["id"], "worker-1", now=110.0)
        self.assertEqual(renewed["lease_expires"], 140.0)
        finished = reopened.complete(claimed["id"], "worker-1", now=120.0)
        self.assertEqual(finished["state"], "completed")
        self.assertEqual(reopened.stats()["completed"], 1)

    def test_expired_lease_is_recovered_once_and_can_be_requeued(self):
        queue = rr.JobQueue(self.path, lease_seconds=5.0)
        job = queue.enqueue("index", {"n": 1})
        queue.claim("worker-1", now=10.0)
        queue.checkpoint(job["id"], "worker-1", {"offset": 8, "items": 2})
        self.assertEqual(queue.recover(now=14.0), 0)
        self.assertEqual(queue.recover(now=16.0), 1)
        interrupted = queue.get(job["id"])
        self.assertEqual(interrupted["state"], "interrupted")
        self.assertEqual(interrupted["checkpoint"], {"offset": 8, "items": 2})
        self.assertEqual(queue.recover(now=17.0), 0)

        queue.requeue_interrupted(job["id"])
        resumed = queue.claim("worker-2", now=18.0)
        self.assertEqual(resumed["attempts"], 2)
        self.assertEqual(resumed["checkpoint"], {"offset": 8, "items": 2})
        with self.assertRaises(rr.JobStateError):
            queue.requeue_interrupted(job["id"])

    def test_interactive_jobs_preempt_batch_jobs(self):
        queue = rr.JobQueue(self.path)
        batch_first = queue.enqueue("batch", {"id": 1}, lane="batch")
        batch_second = queue.enqueue("batch", {"id": 2}, lane="batch", priority=10)
        interactive = queue.enqueue("interactive", {"id": 3}, lane="interactive")
        self.assertEqual([queue.claim("w", now=1.0)["id"] for _ in range(3)],
                         [interactive["id"], batch_second["id"], batch_first["id"]])

    def test_pause_is_cooperative_and_refuses_external_resources(self):
        queue = rr.JobQueue(self.path, lease_seconds=60.0)
        job = queue.enqueue("parse", {})
        queue.claim("worker-1", now=1.0)
        paused = queue.pause(job["id"], "worker-1")
        self.assertEqual(paused["state"], "paused")
        with self.assertRaises(rr.JobPreempted):
            queue.heartbeat(job["id"], "worker-1", now=2.0)
        self.assertIsNone(queue.claim("worker-2", now=2.0))
        queue.resume(job["id"])
        self.assertEqual(queue.claim("worker-2", now=3.0)["id"], job["id"])

        external = queue.enqueue("fetch", {}, external_resource=True)
        queue.claim("worker-3", now=4.0)
        with self.assertRaises(rr.JobStateError):
            queue.pause(external["id"])
        queue.complete(external["id"], "worker-3", now=5.0)

    def test_cancel_and_fail_are_terminal(self):
        queue = rr.JobQueue(self.path)
        first = queue.enqueue("parse", {})
        queue.claim("worker-1", now=1.0)
        failed = queue.fail(first["id"], "worker-1", "x" * 500, now=2.0)
        self.assertEqual(failed["state"], "failed")
        self.assertEqual(len(failed["error"]), rr.MAX_ERROR_CHARS)
        second = queue.enqueue("parse", {})
        self.assertEqual(queue.cancel(second["id"])["state"], "cancelled")
        with self.assertRaises(rr.JobStateError):
            queue.cancel(first["id"])
        with self.assertRaises(rr.JobStateError):
            queue.complete(second["id"], "worker-1")

    def test_invalid_jobs_are_rejected(self):
        queue = rr.JobQueue(self.path)
        with self.assertRaises(rr.ReliabilityError):
            queue.enqueue("../bad", {})
        with self.assertRaises(rr.ReliabilityError):
            queue.enqueue("parse", {"bad": object()})
        with self.assertRaises(rr.ReliabilityError):
            queue.enqueue("parse", {}, lane="other")
        with self.assertRaises(rr.ReliabilityError):
            queue.enqueue("parse", {}, priority=101)
        with self.assertRaises(rr.ReliabilityError):
            queue.enqueue("parse", {"huge": "x" * (rr.MAX_PAYLOAD_BYTES + 1)})
        with self.assertRaises(rr.ReliabilityError):
            queue.list_jobs("unknown")

    def test_simulated_crash_during_import_resumes_from_checkpoint(self):
        queue = rr.JobQueue(self.path, lease_seconds=10.0)
        job = queue.enqueue("import", {"source": "synthetic.jsonl"})
        claimed = queue.claim("worker-1", now=1.0)
        queue.checkpoint(job["id"], "worker-1", {"offset": 3, "items": 3})
        queue.simulate_crash(job["id"], "worker-1")

        self.assertEqual(queue.get(job["id"])["state"], "running")
        self.assertEqual(queue.recover(now=2.0), 1)
        self.assertEqual(queue.get(job["id"])["state"], "interrupted")
        queue.requeue_interrupted(job["id"])
        resumed = queue.claim("worker-2", now=3.0)
        self.assertEqual(resumed["checkpoint"], {"offset": 3, "items": 3})
        queue.complete(resumed["id"], "worker-2", now=4.0)
        self.assertEqual(queue.stats()["completed"], 1)


class BackpressureTests(unittest.TestCase):
    def test_high_and_low_watermarks_prevent_flapping(self):
        gate = rr.Backpressure(high_watermark=4, low_watermark=1)
        self.assertTrue(gate.admit(2))
        self.assertTrue(gate.admit(2))
        self.assertFalse(gate.admit())
        self.assertEqual(gate.state, "paused")
        self.assertEqual(gate.release(2), "paused")
        self.assertEqual(gate.release(1), "open")
        self.assertTrue(gate.admit())
        snapshot = gate.snapshot()
        self.assertEqual((snapshot["admitted"], snapshot["rejected"], snapshot["current"]), (3, 1, 2))

    def test_observe_uses_hysteresis_and_validates_limits(self):
        gate = rr.Backpressure(high_watermark=3, low_watermark=1)
        self.assertEqual(gate.observe(2), "open")
        self.assertEqual(gate.observe(3), "paused")
        self.assertEqual(gate.observe(2), "paused")
        self.assertEqual(gate.observe(1), "open")
        with self.assertRaises(rr.ReliabilityError):
            rr.Backpressure(high_watermark=1, low_watermark=1)


class MetricsTests(unittest.TestCase):
    def test_pipeline_records_all_four_stages(self):
        metrics = rr.MetricsRegistry()
        stages = (
            ("read", lambda value: value + 1),
            ("parse", lambda value: value + 2),
            ("index", lambda value: value + 3),
            ("render", lambda value: value + 4),
        )
        result = rr.run_pipeline(stages, 0, parser="parser.json", metrics=metrics)
        self.assertEqual(result, 10)
        snapshot = metrics.snapshot()
        self.assertEqual(snapshot["totals"]["calls"], 4)
        self.assertEqual(snapshot["totals"]["errors"], 0)
        self.assertEqual(set(snapshot["parsers"]["parser.json"]["stages"]), set(rr.STAGES))
        self.assertEqual(snapshot["parsers"]["parser.json"]["error_rate"], 0.0)

    def test_stage_error_is_recorded_and_reraised(self):
        metrics = rr.MetricsRegistry()

        def explode(value):
            raise RuntimeError("synthetic failure")

        with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
            rr.run_pipeline((("parse", explode),), None, parser="parser.json", metrics=metrics)
        snapshot = metrics.snapshot()["parsers"]["parser.json"]["stages"]["parse"]
        self.assertEqual((snapshot["calls"], snapshot["errors"]), (1, 1))
        self.assertEqual(snapshot["error_rate"], 1.0)

    def test_cancelled_budget_stops_pipeline_before_next_stage(self):
        metrics = rr.MetricsRegistry()
        budget = rr.WorkBudget(max_units=10)
        budget.cancel()
        stages = (("read", lambda value: value), ("parse", lambda value: value))
        with self.assertRaises(rr.JobCancelled):
            rr.run_pipeline(stages, None, parser="parser.json", metrics=metrics, budget=budget)
        self.assertEqual(metrics.snapshot()["totals"]["calls"], 1)

    def test_metrics_reject_free_text_keys_and_values(self):
        metrics = rr.MetricsRegistry()
        with self.assertRaises(rr.ReliabilityError):
            metrics.increment("parser with spaces", "lines")
        with self.assertRaises(rr.ReliabilityError):
            metrics.record_stage("parser.json", "unknown", 0.1)
        with self.assertRaises(rr.ReliabilityError):
            metrics.record_stage("parser.json", "read", -0.1)

    def test_diagnostic_report_has_no_case_content(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = rr.JobQueue(Path(directory) / "queue.sqlite3")
            queue.enqueue("parse", {"secret": "do-not-export-this"})
            metrics = rr.MetricsRegistry()
            metrics.increment("parser.json", "lines", 7)
            metrics.record_stage("parser.json", "parse", 0.01)
            report = rr.diagnostic_report(queue, metrics)
            self.assertEqual(report["mode"], "metrics-only")
            self.assertFalse(report["content_collected"])
            self.assertNotIn("do-not-export-this", repr(report))
            self.assertEqual(report["parsers"]["parser.json"]["counters"]["lines"], 7)
            self.assertEqual(report["queue"]["queued"], 1)
            with self.assertRaises(rr.ReliabilityError):
                rr._assert_metrics_only({"note": "synthetic case content"})


class DescriptorTests(unittest.TestCase):
    def test_detector_sees_a_deliberately_open_file(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.txt"
            source.write_text("synthetic", encoding="utf-8")
            leaked = None
            detector = rr.FdLeakDetector(tolerance=0)
            try:
                with self.assertRaises(rr.FdLeakError) as caught:
                    with detector:
                        leaked = source.open("rb")
                self.assertGreater(caught.exception.args[0].find("grew by"), 0)
                self.assertEqual(detector.last_report["delta"], 1)
            finally:
                if leaked is not None:
                    leaked.close()

    def test_detector_passes_when_handles_are_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.txt"
            source.write_text("synthetic", encoding="utf-8")
            with rr.FdLeakDetector() as detector:
                with source.open("rb") as handle:
                    self.assertEqual(handle.read(9), b"synthetic")
            self.assertFalse(detector.last_report["leaked"])
        with self.assertRaises(rr.ReliabilityError):
            rr.FdLeakDetector(tolerance=-1)


class StressTests(unittest.TestCase):
    def test_cancellation_mid_read_returns_partial_progress(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "large.bin"
            source.write_bytes(b"x" * 4096)
            report = rr.stress_read(source, chunk_bytes=1024, cancel_after_chunks=3)
            self.assertEqual(report["chunks"], 3)
            self.assertEqual(report["bytes_read"], 3072)
            self.assertTrue(report["cancelled"])
            self.assertFalse(report["exhausted"])

            full = rr.stress_read(source, chunk_bytes=1024, probe=lambda index, _: index >= 4)
            self.assertTrue(full["cancelled"])
            complete = rr.stress_read(source, chunk_bytes=1024)
            self.assertEqual(complete["bytes_read"], 4096)
            self.assertTrue(complete["exhausted"])

    def test_stress_read_propagates_budget_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "large.bin"
            source.write_bytes(b"x" * 4096)
            with self.assertRaises(rr.BudgetExceeded):
                rr.stress_read(source, chunk_bytes=1024, budget=rr.WorkBudget(max_units=2))
        with self.assertRaises(rr.ReliabilityError):
            rr.stress_read(__file__, chunk_bytes=0)


class CorruptionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_sqlite_probe_detects_truncated_and_zeroed_copies(self):
        healthy = self.directory / "healthy.sqlite3"
        connection = sqlite3.connect(healthy)
        try:
            connection.execute("CREATE TABLE synthetic (id INTEGER PRIMARY KEY, note TEXT)")
            connection.execute("INSERT INTO synthetic (note) VALUES ('synthetic')")
            connection.commit()
        finally:
            connection.close()
        self.assertTrue(rr.sqlite_integrity(healthy)["ok"])
        for mode in ("truncate", "zero_header"):
            damaged = rr.corrupt_copy(healthy, self.directory / f"{mode}.sqlite3", mode=mode)
            self.assertFalse(rr.sqlite_integrity(damaged)["ok"], mode)
        self.assertTrue(rr.sqlite_integrity(healthy)["ok"])

    def test_zip_probe_detects_corrupt_package_without_extracting(self):
        package = self.directory / "synthetic.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("note.txt", "synthetic evidence package")
        result = rr.zip_integrity(package)
        self.assertTrue(result["ok"])
        self.assertEqual(result["member_count"], 1)
        damaged = rr.corrupt_copy(package, self.directory / "damaged.zip", mode="truncate")
        self.assertFalse(rr.package_integrity(damaged, kind="zip")["ok"])
        self.assertTrue((self.directory / "damaged.zip").exists())

    def test_corrupt_copy_rejects_bad_requests(self):
        source = self.directory / "tiny.bin"
        source.write_bytes(b"abc")
        with self.assertRaises(rr.ReliabilityError):
            rr.corrupt_copy(source, self.directory / "out.bin", mode="unknown")
        with self.assertRaises(rr.ReliabilityError):
            rr.corrupt_copy(source, self.directory / "out.bin", fraction=1.0)
        with self.assertRaises(rr.ReliabilityError):
            rr.package_integrity(source, kind="unsupported")


if __name__ == "__main__":
    unittest.main()
