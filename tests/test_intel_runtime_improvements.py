"""Runtime robustness for the multi-source intel orchestrator.

All connectors here are local fakes: no socket, subprocess or external API is
used. The tests exercise the background pool, run heartbeats, interrupted-run
recovery, result budgets, connector failures and cancellation.
"""

import gc
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from garbage_intel import intel
from garbage_intel.db import _connection, new_id, utc_now
from garbage_intel.errors import NotFoundError
from garbage_intel.intel import (
    Connector,
    Finding,
    get_run,
    recover_interrupted_runs,
    register_connector,
    run_query,
    unregister_connector,
)
from garbage_intel.store import initialize
from garbage_intel.workspace import update_settings


def _drop_temp(temp: tempfile.TemporaryDirectory) -> None:
    """Remove the temporary database once no pooled job still holds it.

    The background pool keeps its worker threads alive between jobs, and a
    connection that is still closing makes cleanup fail: Windows refuses to
    delete the file the thread holds (``WinError 32``) and POSIX reports a
    directory that grew back between the scan and the ``rmdir`` (``ENOTEMPTY``
    from a journal that is replaced as it settles). Drain the pool, then
    collect and retry briefly instead of leaving the directory behind.
    """
    intel._BACKGROUND.submit(lambda: None).result(timeout=10)
    for attempt in range(20):
        try:
            temp.cleanup()
            return
        except OSError:
            if attempt == 19:
                raise
            gc.collect()
            time.sleep(0.1)


class RuntimeCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "intel.sqlite3")
        initialize(self.database)
        # Every connector in these tests is a local fake; never dial a real source.
        update_settings(self.database, {"intel.allow_network": "false"})
        intel.RATE_LIMITER.reset()
        intel._resize_background_pool(4)
        self.registered = []

    def tearDown(self):
        for connector_id in self.registered:
            unregister_connector(connector_id)
        intel.RATE_LIMITER.reset()
        intel._resize_background_pool(4)
        _drop_temp(self.temp)

    def add(self, connector_id, run, **options):
        register_connector(
            Connector(
                connector_id=connector_id,
                name=connector_id,
                description="runtime test source",
                accepts=options.pop("accepts", ("domain",)),
                run=run,
                **options,
            )
        )
        self.registered.append(connector_id)

    def wait_for(self, predicate, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return False

    def heartbeat(self, run_id):
        with _connection(self.database) as connection:
            row = connection.execute(
                "SELECT heartbeat_at FROM intel_run_heartbeats WHERE run_id = ?", (run_id,)
            ).fetchone()
        return row["heartbeat_at"] if row is not None else None

    def settled(self, run_id):
        status = get_run(self.database, run_id)["status"]
        return status not in ("running",)

    def manual_run(self, *, heartbeat_age=None):
        """Insert a run as if a previous process had left it running."""
        run_id = new_id()
        with _connection(self.database) as connection:
            intel._ensure_heartbeats(connection)
            connection.execute(
                """INSERT INTO intel_runs
                   (id, query_type, query_value, status, connector_count, started_at)
                   VALUES (?, 'domain', 'example.com', 'running', 1, ?)""",
                (run_id, utc_now()),
            )
            connection.execute(
                """INSERT INTO intel_results
                   (id, run_id, connector_id, status, fetched_at)
                   VALUES (?, ?, 'manual-source', 'pending', ?)""",
                (new_id(), run_id, utc_now()),
            )
            if heartbeat_age is not None:
                moment = datetime.now(timezone.utc) - timedelta(seconds=heartbeat_age)
                connection.execute(
                    "INSERT INTO intel_run_heartbeats (run_id, heartbeat_at) VALUES (?, ?)",
                    (run_id, moment.isoformat().replace("+00:00", "Z")),
                )
        return run_id


class BackgroundPoolTests(RuntimeCase):
    def test_background_pool_follows_max_workers_setting(self):
        barrier = threading.Barrier(2, timeout=5)

        def pair(context):
            barrier.wait()
            return [Finding("record", context.query_value)]

        self.add("pool-a", pair)
        self.add("pool-b", pair)
        update_settings(self.database, {"intel.max_workers": "2"})
        run = run_query(
            self.database,
            value="example.com",
            connector_ids=["pool-a", "pool-b"],
            wait=False,
        )
        self.assertTrue(self.wait_for(lambda: self.settled(run["id"]), timeout=8))
        final = get_run(self.database, run["id"])
        self.assertEqual(
            {item["status"] for item in final["sources"]}, {"ok"}
        )
        self.assertEqual(getattr(intel._BACKGROUND, "_max_workers", None), 2)

    def test_pool_setting_is_clamped(self):
        self.assertEqual(intel._resize_background_pool(999), None)
        self.assertEqual(getattr(intel._BACKGROUND, "_max_workers", None), 16)


class HeartbeatTests(RuntimeCase):
    def test_live_run_is_not_recovered_and_heartbeat_is_cleared(self):
        release = threading.Event()

        def blocked(context):
            release.wait(5)
            return [Finding("record", context.query_value)]

        self.add("hb-live", blocked)
        try:
            run = run_query(
                self.database, value="example.com", connector_ids=["hb-live"], wait=False
            )
            self.assertTrue(
                self.wait_for(lambda: self.heartbeat(run["id"]) is not None)
            )
            self.assertEqual(recover_interrupted_runs(self.database), 0)
            self.assertEqual(get_run(self.database, run["id"])["status"], "running")
        finally:
            release.set()
        self.assertTrue(self.wait_for(lambda: self.settled(run["id"])))
        self.assertEqual(get_run(self.database, run["id"])["status"], "completed")
        self.assertIsNone(self.heartbeat(run["id"]))

    def test_stale_and_missing_heartbeats_are_recovered(self):
        fresh = self.manual_run(heartbeat_age=1)
        stale = self.manual_run(heartbeat_age=int(intel.HEARTBEAT_STALE_SECONDS) + 10)
        missing = self.manual_run()
        self.assertEqual(recover_interrupted_runs(self.database), 2)
        self.assertEqual(get_run(self.database, fresh)["status"], "running")
        self.assertIsNotNone(self.heartbeat(fresh))
        for run_id in (stale, missing):
            result = get_run(self.database, run_id)
            self.assertEqual(result["status"], "interrupted")
            self.assertEqual(result["sources"][0]["status"], "error")
            self.assertIsNone(self.heartbeat(run_id))
        # Recovery is idempotent: the live run is left untouched.
        self.assertEqual(recover_interrupted_runs(self.database), 0)


class ResultLimitTests(RuntimeCase):
    def test_per_connector_cap_and_duplicate_collapse(self):
        def noisy(context):
            return [Finding("record", "same", {"n": index}) for index in range(500)]

        self.add("limit-noisy", noisy)
        run = run_query(self.database, value="example.com", connector_ids=["limit-noisy"])
        self.assertEqual(len(run["results"]), intel.MAX_FINDINGS_PER_CONNECTOR)
        self.assertEqual(run["result_count"], intel.MAX_FINDINGS_PER_CONNECTOR)

        def duplicated(context):
            return [Finding("record", "same", {}) for _ in range(10)]

        self.add("limit-dupes", duplicated)
        second = run_query(
            self.database,
            value="example.com",
            connector_ids=["limit-dupes"],
            use_cache=False,
        )
        self.assertEqual(len(second["results"]), 1)

    def test_per_run_budget_is_shared_by_connectors(self):
        def many(context):
            return [
                Finding("record", f"value-{index}", {})
                for index in range(200)
            ]

        self.add("budget-a", many)
        self.add("budget-b", many)
        with mock.patch.object(intel, "MAX_RESULTS_PER_RUN", 50):
            run = run_query(
                self.database,
                value="example.com",
                connector_ids=["budget-a", "budget-b"],
            )
        self.assertEqual(len(run["results"]), 50)
        self.assertEqual(run["result_count"], 50)


class ConnectorFailureTests(RuntimeCase):
    class Abort(BaseException):
        pass

    def test_bad_return_shapes_and_base_exception_are_isolated(self):
        def aborting(context):
            raise self.Abort("fatal connector failure")

        def wrong_shape(context):
            return {"record": "value"}

        def junk_items(context):
            return [Finding("record", "good", {}), "not a finding", None]

        self.add("fail-abort", aborting)
        self.add("fail-shape", wrong_shape)
        self.add("fail-junk", junk_items)
        run = run_query(
            self.database,
            value="example.com",
            connector_ids=["fail-abort", "fail-shape", "fail-junk"],
        )
        sources = {item["connector_id"]: item for item in run["sources"]}
        self.assertEqual(run["status"], "completed-with-errors")
        self.assertEqual(sources["fail-abort"]["status"], "error")
        self.assertEqual(sources["fail-abort"]["error"], "connector failed unexpectedly")
        self.assertEqual(sources["fail-shape"]["status"], "error")
        self.assertIn("list of Finding", sources["fail-shape"]["error"])
        self.assertEqual(sources["fail-junk"]["status"], "ok")
        self.assertEqual([item["connector_id"] for item in run["results"]], ["fail-junk"])

    def test_escaped_connector_exception_does_not_abort_other_sources(self):
        original = intel._run_one

        def patched(connector, context, cancelled=lambda: False):
            if connector.connector_id == "fail-escaped":
                raise self.Abort("escaped")
            return original(connector, context, cancelled)

        self.add("fail-escaped", lambda context: [])
        self.add("fail-good", lambda context: [Finding("record", "ok", {})])
        with mock.patch.object(intel, "_run_one", side_effect=patched):
            run = run_query(
                self.database,
                value="example.com",
                connector_ids=["fail-escaped", "fail-good"],
            )
        sources = {item["connector_id"]: item for item in run["sources"]}
        self.assertEqual(sources["fail-escaped"]["status"], "error")
        self.assertIn("escaped", sources["fail-escaped"]["error"])
        self.assertEqual(sources["fail-good"]["status"], "ok")
        self.assertEqual(run["status"], "completed-with-errors")


class CancellationTests(RuntimeCase):
    def test_cancel_started_run_clears_heartbeat(self):
        release = threading.Event()

        def slow(context):
            release.wait(5)
            return [Finding("record", context.query_value)]

        self.add("cancel-slow", slow)
        try:
            run = run_query(
                self.database, value="example.com", connector_ids=["cancel-slow"], wait=False
            )
            self.assertTrue(self.wait_for(lambda: self.heartbeat(run["id"]) is not None))
            intel.cancel_run(self.database, run["id"])
            self.assertTrue(
                self.wait_for(
                    lambda: get_run(self.database, run["id"])["status"] == "cancelled"
                )
            )
            cancelled = get_run(self.database, run["id"])
            self.assertEqual(cancelled["sources"][0]["status"], "cancelled")
            self.assertIsNone(self.heartbeat(run["id"]))
        finally:
            release.set()
        self.assertTrue(self.wait_for(lambda: self.settled(run["id"])))

    def test_cancel_queued_run_when_pool_is_saturated(self):
        blocker = threading.Event()
        futures = [intel._BACKGROUND.submit(blocker.wait, 10) for _ in range(5)]
        try:
            self.add("cancel-queued", lambda context: [])
            run = run_query(
                self.database,
                value="example.com",
                connector_ids=["cancel-queued"],
                wait=False,
            )
            cancelled = intel.cancel_run(self.database, run["id"])
            self.assertEqual(cancelled["status"], "cancelled")
            self.assertEqual(cancelled["sources"][0]["status"], "cancelled")
            self.assertIsNone(self.heartbeat(run["id"]))
        finally:
            blocker.set()
            for future in futures:
                future.result(timeout=10)
        # A queued job still holds the database while it finishes; Windows
        # refuses to delete a file a worker has open, so drain the pool first.
        intel._BACKGROUND.submit(lambda: None).result(timeout=10)
        with self.assertRaises(NotFoundError):
            intel.cancel_run(self.database, new_id())


if __name__ == "__main__":
    unittest.main()
