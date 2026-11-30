"""Scheduling, restart recovery, bounds, diffs and local alerts of monitors.

All sources here are in-process fakes and ``net.fetch`` is blocked, so no test
in this module contacts the network or delivers a webhook.
"""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from garbage_intel import intel, monitoring
from garbage_intel.db import initialize
from garbage_intel.intel import Connector, Finding, register_connector, unregister_connector


class MonitoringSchedTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "sched.sqlite3")
        initialize(self.database)
        intel.RATE_LIMITER.reset()
        self.answers = [["a.example"]]
        self.errors = [None]

        def fake(context):
            if self.errors[0] is not None:
                raise ValueError(self.errors[0])
            return [Finding("subdomain", name) for name in self.answers[0]]

        register_connector(Connector("sched-subs", "Subs", "test", ("domain",), fake))
        self.addCleanup(unregister_connector, "sched-subs")
        self.sent = []

        def blocked(url, **options):
            raise AssertionError("no network allowed in scheduling tests")

        self.addCleanup(patch.object(monitoring.net, "fetch", blocked).stop)
        patch.object(monitoring.net, "fetch", blocked).start()

    def monitor(self, name="Observado", interval=60):
        return monitoring.create_monitor(
            self.database, name=name, value="Example.com", connector_ids=["sched-subs"],
            interval_minutes=interval,
        )

    def set_slot(self, monitor_id, timestamp):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE monitors SET next_run_at = ? WHERE id = ?", (timestamp, monitor_id))

    def slot(self, monitor_id):
        with closing(sqlite3.connect(self.database)) as connection:
            return connection.execute("SELECT next_run_at FROM monitors WHERE id = ?", (monitor_id,)).fetchone()[0]

    def test_fixed_cadence_catches_up_once_without_replaying(self):
        now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
        anchor = monitoring._stamp(now - timedelta(minutes=100))
        # One slot was missed (100 min at a 60 min cadence): jump straight to
        # the first future slot, 20 min ahead, not back to the old slot.
        self.assertEqual(monitoring.next_slot_at(anchor, 60, now=now), monitoring._stamp(now + timedelta(minutes=20)))
        self.assertEqual(monitoring.next_slot_at(monitoring._stamp(now), 60, now=now), monitoring._stamp(now + timedelta(minutes=60)))
        self.assertEqual(monitoring.next_slot_at("", 60, now=now), monitoring._stamp(now + timedelta(minutes=60)))
        self.assertEqual(monitoring.next_slot_at("2026-11-29T10:00:00", 60, now=now), monitoring._stamp(now + timedelta(minutes=60)))
        # A future anchor (clock moved backwards) is kept as-is.
        future = monitoring._stamp(now + timedelta(hours=3))
        self.assertEqual(monitoring.next_slot_at(future, 60, now=now), future)

    def test_backoff_widens_only_after_repeated_failures(self):
        self.assertEqual(monitoring.effective_interval(60, 0), 60)
        self.assertEqual(monitoring.effective_interval(60, 2), 60)
        self.assertEqual(monitoring.effective_interval(60, 3), 120)
        self.assertEqual(monitoring.effective_interval(60, 5), 480)
        self.assertEqual(monitoring.effective_interval(60, 50), monitoring.MAX_BACKOFF_MINUTES)
        self.assertEqual(monitoring.effective_interval(10_000, 9), 10_000)  # never shortens a long interval

    def test_failures_back_off_are_masked_and_notified_once_per_change(self):
        monitor = self.monitor()
        baseline = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(baseline["status"], "baseline")

        secret = "Authorization: Bearer SUPERSECRET123 refused"
        with patch.object(monitoring, "run_query", side_effect=ValueError(secret)):
            first = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(first["status"], "error")
        self.assertEqual(first["consecutive_failures"], 1)
        self.assertNotIn("SUPERSECRET123", first["error"])
        self.assertIn("***", first["error"])
        self.assertEqual(monitoring.notifications(self.database)["unread"], 1)

        with patch.object(monitoring, "run_query", side_effect=ValueError(secret)):
            second = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(second["consecutive_failures"], 2)
        self.assertEqual(monitoring.notifications(self.database)["unread"], 1)  # same error, no new alert
        # A due (overdue) slot is rescheduled with the backed-off wait; a
        # manual run before the slot does not postpone it.
        past = monitoring._stamp(datetime.now(timezone.utc) - timedelta(minutes=10))
        self.set_slot(monitor["id"], past)
        with patch.object(monitoring, "run_query", side_effect=ValueError(secret)):
            third = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual((third["status"], third["consecutive_failures"]), ("error", 3))
        self.assertEqual(third["effective_interval_minutes"], 120)
        self.assertEqual(self.slot(monitor["id"]), monitoring.next_slot_at(past, 120))

        with patch.object(monitoring, "run_query", side_effect=ValueError("different failure now")):
            monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(monitoring.notifications(self.database)["unread"], 2)
        inbox = monitoring.notifications(self.database)["items"]
        self.assertTrue(all("SUPERSECRET123" not in item["title"] + item["body"] for item in inbox))

        recovered = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual((recovered["status"], recovered["consecutive_failures"]), ("unchanged", 0))
        self.assertEqual(recovered["effective_interval_minutes"], 60)
        self.assertEqual(monitoring.notifications(self.database)["unread"], 2)

    def test_diff_is_sorted_bounded_and_counts_the_full_change(self):
        with patch.object(monitoring, "MAX_DIFF_ITEMS", 3):
            monitor = self.monitor()
            self.answers[0] = ["z.example", "a.example", "m.example"]
            self.assertEqual(monitoring.run_monitor(self.database, monitor["id"])["status"], "baseline")
            self.answers[0] = ["c.example", "b.example", "a.example", "e.example", "d.example", "m.example"]
            changed = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(changed["status"], "changed")
        self.assertEqual((changed["added_count"], changed["removed_count"]), (4, 1))
        self.assertEqual([item["value"] for item in changed["added"]], ["b.example", "c.example", "d.example"])
        self.assertEqual([item["value"] for item in changed["removed"]], ["z.example"])
        self.assertTrue(changed["truncated"])
        history = monitoring.monitor_runs(self.database, monitor["id"])["items"][0]
        self.assertTrue(history["truncated"])
        self.assertEqual(history["consecutive_failures"], 0)
        self.assertIn("b.example", monitoring.notifications(self.database)["items"][0]["body"])

    def test_restart_recovery_repairs_schedules_without_sending_anything(self):
        now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
        late = self.monitor("Atrasado")
        broken = self.monitor("Quebrado")
        future = self.monitor("Futuro")
        self.set_slot(late["id"], monitoring._stamp(now - timedelta(hours=5)))
        self.set_slot(broken["id"], "")
        self.set_slot(future["id"], monitoring._stamp(now + timedelta(hours=2)))
        monitoring._RUNNING.add(late["id"])
        self.addCleanup(monitoring._RUNNING.discard, late["id"])

        summary = monitoring.recover_after_restart(self.database, now=now)
        self.assertEqual(summary["cleared_locks"], 1)
        self.assertIn("Quebrado", summary["repaired"])
        self.assertEqual([item["id"] for item in summary["overdue"]], [late["id"]])
        self.assertEqual(summary["overdue"][0]["missed_slots"], 5)
        self.assertTrue(summary["notified"])
        self.assertNotEqual(self.slot(broken["id"]), "")
        self.assertFalse(monitoring.webhook(self.database)["configured"])
        notices = monitoring.notifications(self.database)["items"]
        self.assertEqual([item["kind"] for item in notices], ["recovery"])
        self.assertIn(notices[0]["monitor_id"], (late["id"], broken["id"]))
        self.assertEqual(monitoring.due_monitors(self.database, now=now), [late["id"], broken["id"]])
        self.assertFalse(monitoring.recover_after_restart(self.database, now=now)["notified"])  # no duplicate alert

    def test_scheduler_bounds_work_and_survives_a_stop_start_cycle(self):
        monitors = [self.monitor(f"M{i}") for i in range(3)]
        past = monitoring._stamp(datetime.now(timezone.utc) - timedelta(hours=1))
        for item in monitors:
            self.set_slot(item["id"], past)
        scheduler = monitoring.Scheduler()
        scheduler._database = self.database
        self.addCleanup(scheduler.stop)
        self.assertEqual(scheduler.tick(limit=2), 2)
        self.assertEqual(scheduler.last_run_count, 2)
        self.assertEqual(len(monitoring.due_monitors(self.database)), 1)
        self.assertEqual(scheduler.tick(limit=2), 1)
        self.assertEqual(scheduler.tick(limit=2), 0)
        self.assertTrue(scheduler.status(self.database)["last_tick"])
        self.assertEqual(scheduler.status(self.database)["max_runs_per_tick"], monitoring.MAX_RUNS_PER_TICK)

        later = monitoring._stamp(datetime.now(timezone.utc) + timedelta(hours=1))
        for item in monitors:
            self.set_slot(item["id"], later)
        fresh = monitoring.Scheduler()
        self.addCleanup(fresh.stop)
        self.assertEqual(fresh.status(self.database)["last_tick"], scheduler.last_tick)
        self.assertFalse(fresh.status(self.database)["running"])
        fresh.start(self.database, recover=False)
        self.assertTrue(fresh.status(self.database)["running"])
        fresh.stop()
        self.assertFalse(fresh.status(self.database)["running"])
        fresh.start(self.database, recover=False)
        self.assertTrue(fresh.status(self.database)["running"])

    def test_notification_failure_does_not_discard_the_run(self):
        monitor = self.monitor()
        monitoring.run_monitor(self.database, monitor["id"])  # baseline
        self.answers[0] = ["b.example"]
        real_id = monitoring.new_id()

        def flaky_new_id():
            if flaky_new_id.calls == 0:
                flaky_new_id.calls += 1
                return real_id
            raise sqlite3.OperationalError("notifications table is full")

        flaky_new_id.calls = 0
        with patch.object(monitoring, "new_id", flaky_new_id):
            record = monitoring.run_monitor(self.database, monitor["id"])
        self.assertEqual(record["status"], "changed")
        self.assertIn("notifications table is full", record["notification_error"])
        history = monitoring.monitor_runs(self.database, monitor["id"])["items"]
        self.assertEqual([item["status"] for item in history], ["changed", "baseline"])
        self.assertEqual(monitoring.notifications(self.database)["unread"], 0)
        self.assertNotEqual(self.slot(monitor["id"]), "")

    def test_history_is_bounded_and_no_webhook_is_configured(self):
        with patch.object(monitoring, "MAX_RUN_HISTORY", 3):
            monitor = self.monitor()
            for index in range(6):
                self.answers[0] = [f"h{index}.example"]
                monitoring.run_monitor(self.database, monitor["id"])
            items = monitoring.monitor_runs(self.database, monitor["id"], limit=50)["items"]
        self.assertEqual(len(items), 3)
        self.assertEqual([item["status"] for item in items], ["changed", "changed", "changed"])
        self.assertEqual(monitoring.webhook(self.database)["configured"], False)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
