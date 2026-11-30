"""Local, offline tests for the hunting workbench (G-0935..G-0950)."""

import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import hunt_workbench as hw


class HeatmapTests(unittest.TestCase):
    def events(self):
        return [
            hw.WorkbenchEvent("e1", "2026-01-05T09:30:00+00:00", "UTC"),
            hw.WorkbenchEvent("e2", "2026-01-05T11:30:00+00:00", "+02:00"),
            hw.WorkbenchEvent("e3", "2026-01-06T23:30:00+00:00", "-05:00"),
            hw.WorkbenchEvent("e4", "2026-01-06T23:45:00+00:00", "America/Sao_Paulo"),
        ]

    def test_g0935_heatmap_uses_declared_local_time_and_keeps_zone_provenance(self):
        heat = hw.build_heatmap(self.events())
        grid = heat.as_grid()
        self.assertEqual(len(grid), 7)
        self.assertEqual([len(row) for row in grid], [24] * 7)
        self.assertEqual(grid[0][9], 1)
        self.assertEqual(grid[0][13], 1)
        self.assertEqual(grid[1][18], 1)  # -05:00 -> 18:30 Tuesday
        self.assertEqual(grid[1][20], 1)  #America/Sao_Paulo -> 20:30 Tuesday
        self.assertEqual(heat.total, 4)
        monday_13 = next(c for c in heat.cells if c.weekday == "Mon" and c.hour == 13)
        self.assertEqual(monday_13.timezones, ("+02:00",))
        self.assertIn("America/Sao_Paulo", heat.declared_timezones)
        self.assertIn("no attribution to people", heat.note)

    def test_g0935_heatmap_rejects_naive_timestamps_and_unknown_zones(self):
        with self.assertRaises(hw.WorkbenchError):
            hw.WorkbenchEvent("e", "2026-01-05T09:30:00", "UTC")
        with self.assertRaises(hw.WorkbenchError):
            hw.WorkbenchEvent("e", "2026-01-05T09:30:00Z", "Mars/Olympus")
        with self.assertRaises(hw.WorkbenchError):
            hw.build_heatmap([{"event_id": "e", "timestamp": "not-a-date", "timezone": "UTC"}])

    def test_g0936_compares_equivalent_weekday_hour_slices(self):
        reference = [hw.WorkbenchEvent("r1", "2026-01-05T09:10:00Z", "UTC")]
        candidate = [
            hw.WorkbenchEvent("c1", "2026-01-12T09:10:00Z", "UTC"),
            hw.WorkbenchEvent("c2", "2026-01-12T09:40:00Z", "UTC"),
        ]
        report = hw.compare_equivalent_days(reference, candidate)
        self.assertEqual((report.reference_total, report.candidate_total), (1, 2))
        row = report.rows[0]
        self.assertEqual((row.weekday, row.hour, row.delta, row.ratio), ("Mon", 9, 1, 2.0))
        self.assertTrue(all(row.weekday in hw.WEEKDAYS for row in report.rows))
        self.assertIn("no routine or person is inferred", report.note)
        self.assertEqual(len(hw.compare_equivalent_days([], []).rows), 0)


class ExportTests(unittest.TestCase):
    def records(self):
        return [
            {
                "user_name": "alice",
                "hostname": "host-1",
                "event": {"source": "sysmon", "dst_ip": "10.0.0.9", "count": 2},
                "payload": "SECRET_RAW_LINE",
            },
            {
                "username": "bob",
                "event": {"source": "sysmon", "dst_ip": "10.0.0.9", "count": 1},
                "payload": "OTHER_SECRET_LINE",
            },
        ]

    def test_g0937_export_hides_identifier_fields_recursively(self):
        policy = hw.ExportPolicy()
        cleaned, hidden = hw.apply_export_policy(self.records()[0], policy)
        self.assertEqual(hidden, 3)
        self.assertEqual(cleaned["user_name"], policy.replacement)
        self.assertEqual(cleaned["hostname"], policy.replacement)
        self.assertEqual(cleaned["event"]["dst_ip"], policy.replacement)
        self.assertEqual(cleaned["event"]["source"], "sysmon")
        exported = hw.export_hunt_records(self.records(), policy, title=" hunting ")
        self.assertEqual(exported["title"], "hunting")
        self.assertEqual(exported["hidden_values"], 5)
        self.assertTrue(exported["raw_payload_filtered"])
        self.assertIn("SECRET_RAW_LINE", json.dumps(exported))  # non-identifier fields survive

    def test_g0937_drop_policy_removes_keys_and_validation_holds(self):
        policy = hw.ExportPolicy(drop=True)
        cleaned, hidden = hw.apply_export_policy(self.records()[0], policy)
        self.assertEqual(hidden, 3)
        self.assertNotIn("user_name", cleaned)
        self.assertNotIn("hostname", cleaned)
        self.assertNotIn("dst_ip", cleaned["event"])
        with self.assertRaises(hw.WorkbenchError):
            hw.ExportPolicy(hidden_fields=frozenset())
        with self.assertRaises(hw.WorkbenchError):
            hw.ExportPolicy(replacement="ok\nnext")
        with self.assertRaises(TypeError):
            hw.apply_export_policy([], policy)

    def test_g0949_aggregate_export_emits_counts_only(self):
        rows = hw.aggregate_export(self.records(), ["event", "count"])
        payload = rows.to_dict()
        self.assertFalse(payload["raw_payload_included"])
        self.assertEqual(payload["total_records"], 2)
        self.assertNotIn("SECRET_RAW_LINE", json.dumps(payload))
        self.assertNotIn("10.0.0.9", json.dumps(payload))  # identifier never grouped in clear
        self.assertEqual(sum(row["count"] for row in payload["rows"]), 2)
        with self.assertRaises(hw.WorkbenchError):
            hw.aggregate_export([], ["source", "SOURCE"])


class TemplateTests(unittest.TestCase):
    def test_g0938_to_g0941_templates_are_inert_and_cover_topics(self):
        categories = {item.category for item in hw.TEMPLATES}
        self.assertEqual(
            categories,
            {"persistence", "service_driver", "firewall", "script_exec", "network_baseline"},
        )
        self.assertEqual(len(hw.list_templates()), 5)
        self.assertEqual(len(hw.list_templates("firewall")), 1)
        for item in hw.TEMPLATES:
            self.assertTrue(item.sources and item.coverage and item.query and item.limitations)
            self.assertTrue(item.tags)
            self.assertNotIn("import ", item.query)
            self.assertNotIn("subprocess", item.query)
        self.assertEqual(hw.get_template("TPL-FIREWALL-003").category, "firewall")
        with self.assertRaises(hw.WorkbenchError):
            hw.get_template("TPL-UNKNOWN")

    def test_g0942_network_baseline_reports_technical_deviations(self):
        baseline = hw.NetworkBaseline("srv", ("10.0.0.0/8",), (443,))
        self.assertEqual(baseline.deviations({"dst_ip": "10.1.2.3", "dst_port": 443}), ())
        self.assertEqual(
            baseline.deviations({"dst_ip": "192.0.2.1", "dst_port": 8080}),
            ("destination outside baseline networks", "destination port outside baseline"),
        )
        self.assertEqual(
            baseline.deviations({"dst_ip": "10.0.0.1", "dst_port": "bad"}),
            ("invalid destination port",),
        )
        with self.assertRaises(hw.WorkbenchError):
            hw.NetworkBaseline("empty")
        with self.assertRaises(hw.WorkbenchError):
            hw.NetworkBaseline("bad", ("not-a-cidr",))


class AbsenceAndNotebookTests(unittest.TestCase):
    def records(self):
        return [
            {"source": "sysmon", "event_id": 1},
            {"source": "auditd", "event_id": 1},
            {"source": "proxy", "event_id": 3},
        ]

    def test_g0943_absence_hunt_requires_sources_and_coverage(self):
        with self.assertRaises(hw.WorkbenchError):
            hw.run_absence_hunt({"statement": "find nothing"}, self.records(), lambda r: True)
        with self.assertRaises(TypeError):
            hw.run_absence_hunt(
                {"sources": ["sysmon"], "coverage": "x", "statement": "y", "hunt_id": "h"},
                self.records(),
                "not-callable",
            )
        request = hw.AbsenceRequest("h1", ("sysmon", "auditd"), "sysmon+auditd, 24h", "no matching event")
        result = hw.run_absence_hunt(request, self.records(), lambda r: r["event_id"] == 99)
        self.assertTrue(result.absent)
        self.assertEqual((result.sources, result.records_examined), (("auditd", "sysmon"), 3))
        found = hw.run_absence_hunt(request, self.records(), lambda r: r["event_id"] == 1)
        self.assertFalse(found.absent)
        self.assertEqual(found.matches, 2)
        self.assertIn("not a global claim", found.note)

    def test_g0944_markdown_notebook_has_query_result_limits_and_conclusion(self):
        text = hw.render_markdown_notebook(
            "Contagem de eventos",
            "source in (sysmon, auditd) AND event_id = 1",
            {"sysmon": 1},
            ["sem cobertura de proxy", "dados sintéticos"],
            "Nenhuma ausência global comprovada.",
            metadata={"hunt_id": "h1"},
        )
        for section in ("# Contagem de eventos", "## Consulta", "## Resultado", "## Limitações", "## Conclusão", "## Metadados"):
            self.assertIn(section, text)
        self.assertIn("source in (sysmon, auditd)", text)
        self.assertIn('"sysmon": 1', text)
        self.assertIn("- sem cobertura de proxy", text)
        self.assertIn("hunt_id: h1", text)
        self.assertIn("nenhuma atribuição a pessoas", text)
        with self.assertRaises(TypeError):
            hw.render_markdown_notebook("t", "q", {}, 123, "c")


class VersionAndReplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.fixture_path = self.dir / "events.log"
        self.fixture_path.write_bytes(b"line one\nline two\n")
        self.fixture = hw.hash_fixture(self.fixture_path, "fixture-1")

    def tearDown(self):
        self.tmp.cleanup()

    def store(self):
        store = hw.new_versioned_query("q1")
        hw.add_query_version(
            store, "count event_id = 1", "initial", created_at="v1",
            fixture_digest=self.fixture.sha256,
        )
        hw.add_query_version(store, "count event_id = 2", "adjust filter", created_at="v2")
        return store

    def test_g0945_query_versions_keep_history_and_diff(self):
        store = self.store()
        history = hw.query_history(store)
        self.assertEqual([item.version for item in history], [1, 2])
        self.assertEqual(history[0].statement, "count event_id = 1")
        self.assertEqual(history[0].created_at, "v1")
        self.assertEqual(len(history[0].digest), 64)
        diff = hw.diff_query_versions(store, 1, 2)
        self.assertIn("-count event_id = 1", diff)
        self.assertIn("+count event_id = 2", diff)
        restored = hw.VersionedQuery.from_json(store.to_json())
        self.assertEqual(hw.query_history(restored)[1].note, "adjust filter")
        with self.assertRaises(hw.WorkbenchError):
            hw.diff_query_versions(store, 1, 9)
        with self.assertRaises(hw.WorkbenchError):
            hw.VersionedQuery.from_json('{"version": 99}')

    def test_g0946_replay_is_deterministic_and_refuses_changed_fixtures(self):
        store = self.store()
        fixture = self.fixture
        calls = []

        def executor(version, fixed):
            calls.append((version.version, fixed.fixture_id))
            return {"lines": 2, "filter": version.statement}

        first = hw.replay_on_fixture(store, "q1", 1, fixture, executor)
        second = hw.replay_on_fixture(store, "q1", 1, fixture, executor)
        self.assertEqual(first.replay_id, second.replay_id)
        self.assertTrue(first.same_bytes and first.ok and first.matched_expected)
        self.assertEqual(first.result["lines"], 2)
        self.assertEqual(len(calls), 2)
        changed = hw.replay_on_fixture(store, "q1", 1, fixture, executor, expected_digest="0" * 64)
        self.assertFalse(changed.same_bytes)
        self.assertFalse(changed.ok)
        self.assertEqual(len(calls), 2)  # executor not called again
        mismatch = hw.replay_on_fixture(
            store, "q1", 1, fixture, executor, expected_result={"lines": 9}
        )
        self.assertTrue(mismatch.ok)
        self.assertFalse(mismatch.matched_expected)

    def test_g0946_replay_records_executor_errors_without_raising(self):
        store = self.store()
        fixture = hw.hash_fixture(self.fixture_path)

        def broken(version, fixed):
            raise RuntimeError("boom")

        replay = hw.replay_on_fixture(store, "q1", 2, fixture, broken)
        self.assertFalse(replay.ok)
        self.assertEqual(replay.error, "RuntimeError: boom")


class ParserCostAndIndexTests(unittest.TestCase):
    def test_g0947_compares_parser_outputs_without_inferring_causes(self):
        before = hw.ParserResult("sysmon", "1.0", "q1", (
            {"event_key": "a", "field": "old"},
            {"event_key": "gone", "field": 1},
        ))
        after = hw.ParserResult("sysmon", "1.1", "q1", (
            {"event_key": "a", "field": "new"},
            {"event_key": "fresh", "field": 2},
        ))
        report = hw.compare_parser_results(before, after)
        self.assertEqual((report.before_count, report.after_count), (2, 2))
        changes = {item.event_key: item.change for item in report.changes}
        self.assertEqual(changes, {"a": "changed", "fresh": "added", "gone": "removed"})
        changed = next(item for item in report.changes if item.change == "changed")
        self.assertEqual(changed.fields, ("field",))
        self.assertIn("no claim about parser correctness", report.note)
        with self.assertRaises(hw.WorkbenchError):
            hw.compare_parser_results(before, hw.ParserResult("other", "1.0", "q1", ()))

    def test_g0948_cost_reports_lines_time_and_approx_memory(self):
        ticks = iter((10.0, 10.25))

        def executor(probe):
            probe.count_line(2)
            probe.count_line(3)
            return [0] * 1024

        result, cost = hw.measure_query_cost(executor, clock=lambda: next(ticks))
        self.assertEqual(len(result), 1024)
        self.assertEqual(cost.lines_read, 5)
        self.assertEqual(cost.elapsed_ms, 250.0)
        self.assertGreaterEqual(cost.approx_memory_bytes, 0)
        text = hw.format_query_cost(cost)
        self.assertIn("lines=5", text)
        self.assertIn("250.000 ms", text)
        with self.assertRaises(hw.WorkbenchError):
            hw.CostProbe().count_line(-1)

    def test_g0950_index_stores_titles_and_technical_tags(self):
        index = hw.HuntIndex()
        entry = hw.add_index_entry(
            index, "Firewall rules", ["windows", "firewall"],
            entry_id="e1", query_id="TPL-FIREWALL-003", note="regras",
        )
        self.assertEqual(entry.tags, ("firewall", "windows"))
        self.assertEqual(hw.search_index(index, tag="firewall"), (entry,))
        self.assertEqual(hw.search_index(index, text="RULES"), (entry,))
        self.assertEqual(hw.search_index(index, tag="dns"), ())
        restored = hw.HuntIndex.from_json(index.to_json())
        self.assertEqual(restored.entries[0].query_id, "TPL-FIREWALL-003")
        self.assertEqual(len(hw.index_from_templates().entries), 5)
        with self.assertRaises(hw.WorkbenchError):
            hw.add_index_entry(index, "bad", ["Pessoal"])
        with self.assertRaises(hw.WorkbenchError):
            hw.HuntIndex.from_json('{"version": 99}')


if __name__ == "__main__":
    unittest.main()
