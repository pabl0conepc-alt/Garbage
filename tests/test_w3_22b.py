"""Tests for the offline ingestion/query workbench (G-1076..G-1100)."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from garbage_intel import data_workbench as dw


def _records() -> list[dict]:
    return [
        {
            "id": 1,
            "external_id": "CVE-2024-0001",
            "namespace": "nvd",
            "value": "alpha",
            "event": {
                "time": "2024-01-01T00:10:00Z",
                "kind": "network",
                "detail": {"port": 443},
            },
        },
        {
            "id": 2,
            "external_id": "CVE-2024-0001",
            "namespace": "osv",
            "value": "alpha",
            "event": {
                "time": "2024-01-01T00:20:00+00:00",
                "kind": "network",
                "detail": {"port": 443},
            },
        },
        {
            "id": 3,
            "external_id": "GHSA-abcd-efgh",
            "namespace": "osv",
            "value": "beta",
            "event": {
                "time": "2024-01-02T12:00:00-03:00",
                "kind": "process",
                "detail": {"port": 22},
            },
        },
    ]


class DedupTests(unittest.TestCase):
    """G-1076 / G-1077 / G-1078."""

    def test_exact_versus_approximate_are_distinct_methods(self):
        records = _records()
        report = dw.exact_groups(records, key_fields=["value"])
        self.assertEqual(report["method"], "exact")
        self.assertEqual(report["duplicate_records"], 1)
        self.assertEqual([len(group["indices"]) for group in report["groups"]], [2])

        fuzzy = dw.approximate_groups(records, fields=["value", "external_id"], threshold=0.7)
        self.assertEqual(fuzzy["method"], "approximate")
        self.assertIn(0, fuzzy["groups"][0]["indices"])
        self.assertIn(1, fuzzy["groups"][0]["indices"])
        self.assertEqual(records, _records())  # reports never mutate input

    def test_deduplicate_dispatch_and_invalid_mode(self):
        self.assertEqual(dw.deduplicate(_records(), mode="exact", key_fields=["value"])["method"], "exact")
        with self.assertRaises(ValueError):
            dw.deduplicate(_records(), mode="unknown")

    def test_composite_key_policy_by_dataset_type(self):
        policy = dw.DedupKeyPolicy({"events": ["external_id", "namespace"]})
        self.assertEqual(policy.get("events"), ("external_id", "namespace"))
        report = dw.exact_groups(_records(), dataset_type="events", policy=policy)
        self.assertEqual(report["key_fields"], ["external_id", "namespace"])
        self.assertEqual(report["duplicate_records"], 0)
        self.assertEqual(policy.to_dict(), {"events": ["external_id", "namespace"]})
        self.assertEqual(dw.DedupKeyPolicy.from_dict(policy.to_dict()).get("events"), policy.get("events"))
        with self.assertRaises(ValueError):
            policy.set("bad", "")

    def test_external_id_collision_between_sources(self):
        shared = _records()[1]
        collision = dw.external_id_collisions(
            [dict(shared)],
            [dict(shared)],
            id_field="external_id",
            namespace_field="namespace",
        )
        self.assertEqual(collision["collision_count"], 1)
        self.assertEqual(collision["collisions"][0]["namespace"], "osv")
        self.assertFalse(collision["collisions"][0]["content_conflict"])

    def test_external_id_collision_marks_conflicting_payloads(self):
        left = [{"external_id": "ID-1", "value": "a"}]
        right = [{"external_id": "ID-1", "value": "b"}]
        report = dw.external_id_collisions(left, right, payload_fields=["value"])
        self.assertTrue(report["collisions"][0]["content_conflict"])


class NestedTimeTests(unittest.TestCase):
    """G-1079 / G-1080 / G-1081."""

    def test_nested_query_with_depth_and_item_limits(self):
        records = _records()
        self.assertEqual(dw.nested_lookup(records[0], "event.detail.port"), 443)
        self.assertIs(dw.nested_lookup(records[0], "event.missing"), dw.MISSING)
        with self.assertRaises(dw.TraversalLimit):
            dw.nested_values(records[0], "event.detail.port", max_depth=1)
        found = dw.query_nested(records, "event.kind", equals="network")
        self.assertEqual(found["match_count"], 2)
        self.assertEqual(dw.query_nested(records, "event.kind", exists=True)["match_count"], 3)

    def test_time_range_requires_explicit_timezone(self):
        records = _records()
        report = dw.filter_by_time(
            records,
            "event.time",
            start="2024-01-01T00:00:00Z",
            end="2024-01-01T01:00:00Z",
            tz="UTC",
        )
        self.assertEqual(report["kept_count"], 2)
        self.assertEqual(report["skipped"], [])
        with self.assertRaises(ValueError):
            dw.parse_time_range("2024-01-01T00:00:00", "2024-01-02T00:00:00", tz="")
        shifted = dw.filter_by_time(
            records,
            "event.time",
            start="2024-01-02T15:00:00Z",
            end="2024-01-02T16:00:00Z",
            tz="-03:00",
        )
        self.assertEqual(shifted["kept_count"], 1)

    def test_time_window_aggregation_by_dimension(self):
        report = dw.time_window_aggregation(
            _records(), time_field="event.time", dimension_field="event.kind", window="1h"
        )
        self.assertEqual(report["window_seconds"], 3600)
        self.assertEqual([row["count"] for row in report["rows"]], [2, 1])
        self.assertEqual(report["rows"][0]["dimension"], "network")
        self.assertTrue(report["rows"][0]["window_start"].endswith("Z"))


class SqlConsoleTests(unittest.TestCase):
    """G-1082 / G-1083 / G-1084 / G-1085 / G-1086."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.database = self.directory / "copy.sqlite3"
        connection = sqlite3.connect(self.database)
        connection.execute("CREATE TABLE events (id INTEGER, kind TEXT)")
        connection.executemany(
            "INSERT INTO events VALUES (?, ?)", [(1, "net"), (2, "proc"), (3, "net")]
        )
        connection.commit()
        connection.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _digest(self) -> str:
        return hashlib.sha256(self.database.read_bytes()).hexdigest()

    def test_mutations_and_multi_statements_are_blocked(self):
        for sql in (
            "UPDATE events SET kind='x'",
            "DELETE FROM events",
            "DROP TABLE events",
            "ATTACH DATABASE 'other.db' AS other",
            "PRAGMA journal_mode = WAL",
            "SELECT load_extension('x')",
            "SELECT 1; SELECT 2",
        ):
            self.assertFalse(dw.classify_sql(sql).allowed, sql)
        self.assertTrue(dw.classify_sql("SELECT id FROM events WHERE kind = 'net'").allowed)
        self.assertTrue(dw.classify_sql("PRAGMA table_info(events)").allowed)

    def test_saved_query_runs_only_against_registered_copy(self):
        before = self._digest()
        registry = dw.DatasetRegistry(allow_root=self.directory)
        registry.register("events", self.database)
        store = dw.SavedQueryStore(registry)
        definition = store.save(
            "by_kind", "SELECT id, kind FROM events WHERE kind = :kind", "events", version=3
        )
        self.assertEqual(definition["version"], 3)
        result = store.run("by_kind", params={"kind": "net"})
        self.assertEqual([row["id"] for row in result["rows"]], [1, 3])
        self.assertEqual(result["definition"]["sha256"], definition["sha256"])
        self.assertEqual(self._digest(), before)
        with self.assertRaises(ValueError):
            store.save("bad", "DELETE FROM events", "events")
        outside = Path(tempfile.gettempdir()) / f"w3_22b_{os.getpid()}.sqlite3"
        outside.touch()
        try:
            with self.assertRaises(ValueError):
                registry.register("outside", outside)
        finally:
            outside.unlink()
        self.assertIn("by_kind", [query["name"] for query in store.list()])

    def test_explain_plan_and_read_only_execution(self):
        before = self._digest()
        report = dw.explain_query(
            self.database, "SELECT id FROM events WHERE id > :minimum", params={"minimum": 1}, execute=True
        )
        self.assertTrue(report["allowed"])
        self.assertTrue(report["plan"])
        self.assertFalse(report["slow"])
        self.assertEqual(len(report["rows"]), 2)
        self.assertFalse(dw.explain_query(self.database, "UPDATE events SET id=1")["allowed"])
        self.assertEqual(self._digest(), before)

    def test_index_requests_require_explicit_approval(self):
        board = dw.IndexRequestBoard()
        request = board.request(self.database, "events", ["kind"])
        self.assertEqual(len(board.pending()), 1)
        self.assertIn('"events"', request["sql"])
        self.assertFalse(board.approve(request["id"])["approved"])
        connection = sqlite3.connect(self.database)
        try:
            self.assertTrue(board.approve(request["id"], connection)["approved"])
            indexes = {row[1] for row in connection.execute("PRAGMA index_list(events)")}
        finally:
            connection.close()
        self.assertIn(request["index_name"], indexes)
        self.assertEqual(board.pending(), [])
        with self.assertRaises(ValueError):
            board.request(self.database, "events;DROP", ["kind"])

    def test_cardinality_estimation_for_recurring_filters(self):
        report = dw.field_cardinality(_records(), ["value", "event.detail.port"], top=2)
        self.assertEqual(report["fields"][0]["distinct"], 2)
        self.assertEqual(report["fields"][1]["selectivity"], 0.666667)
        self.assertEqual(report["fields"][1]["top_values"][0]["value"], "443")
        filters = dw.recurring_filter_fields(
            ["SELECT * FROM events WHERE kind = 1 AND id >= 2", "SELECT * FROM events WHERE kind = 3"]
        )
        self.assertEqual(filters["fields"], ["id", "kind"])
        self.assertEqual(filters["uses"]["kind"], 2)


class IdentifierTests(unittest.TestCase):
    """G-1087 / G-1088 / G-1089."""

    def test_identifier_tokenisation_and_prefix_search(self):
        info = dw.tokenize_identifier("CVE-2024-1234")
        self.assertEqual(info["tokens"], ["CVE", "2024", "1234"])
        self.assertIn("cve", info["prefixes"])
        index = dw.build_prefix_index(_records(), ["external_id"])
        self.assertIn(2, index["index"]["gh"])  # 'gh' from GHSA in record 3
        found = dw.prefix_search(_records(), "external_id", "cve")
        self.assertEqual(found["match_count"], 2)
        self.assertEqual(found["matches"][0]["index"], 0)

    def test_synonym_dictionary_is_editable_and_cycle_safe(self):
        dictionary = dw.SynonymDictionary()
        dictionary.add("cve", "common vulnerability")
        dictionary.add("common vulnerability", "cve-id", preferred="cve")
        self.assertEqual(dictionary.canonical("CVE-ID"), "cve")
        expanded = dictionary.expand("cve-id")
        self.assertIn("common vulnerability", expanded["synonyms"])
        self.assertTrue(dictionary.remove("cve-id"))
        self.assertNotIn("cve-id", dictionary.component("cve"))
        restored = dw.SynonymDictionary.from_dict(dictionary.to_dict())
        self.assertEqual(restored.canonical("cve"), "cve")

    def test_regex_is_bounded_by_input_pattern_and_steps(self):
        self.assertTrue(dw.regex_search("CVE-2024-1234", r"CVE-\d{4}-\d+")["matched"])
        self.assertTrue(dw.regex_search("abc-XYZ", r"^abc\-[A-Z]{3}$")["matched"])
        limited = dw.regex_search("a" * 100, "a", max_input_bytes=10)
        self.assertTrue(limited["limited"])
        self.assertEqual(limited["reason"], "input_bytes")
        pattern = dw.regex_search("abc", "a" * 300, max_pattern_chars=64)
        self.assertEqual(pattern["reason"], "pattern_chars")
        steps = dw.regex_search("a" * 100, r".*b", max_steps=10)
        self.assertTrue(steps["limited"])
        self.assertEqual(steps["reason"], "step_budget")
        self.assertFalse(dw.regex_search("abc", "(a")["matched"])


class EventQueryTests(unittest.TestCase):
    """G-1090 / G-1091 / G-1092."""

    def test_boolean_event_query_language(self):
        records = _records()
        found = dw.run_event_query(records, "event.kind = network AND id >= 2")
        self.assertEqual([item["index"] for item in found["matches"]], [1])
        found = dw.run_event_query(records, "value ~ alpha OR id = 3")
        self.assertEqual(len(found["matches"]), 3)
        found = dw.run_event_query(records, "NOT event.kind = network")
        self.assertEqual([item["index"] for item in found["matches"]], [2])
        self.assertEqual(len(dw.run_event_query(records, "port", limit=1)["matches"]), 1)
        with self.assertRaises(dw.QuerySyntaxError):
            dw.parse_event_query("id =")

    def test_static_validation_of_both_query_languages(self):
        invalid = dw.validate_event_query("event.kind = AND")
        self.assertFalse(invalid["ok"])
        self.assertIsInstance(invalid["errors"][0]["position"], int)
        valid = dw.validate_query("id > 1", kind="event")
        self.assertTrue(valid["ok"])
        sql = dw.validate_query(
            "SELECT * FROM events WHERE id = 1",
            kind="sql",
            schema={"events": ["id", "kind"]},
        )
        self.assertTrue(sql["ok"])
        self.assertIn("select_star", sql["warnings"])
        bad = dw.validate_query(
            "SELECT missing FROM unknown WHERE id = 1",
            kind="sql",
            schema={"events": ["id", "kind"]},
        )
        self.assertFalse(bad["ok"])
        self.assertIn("unknown_table:unknown", bad["errors"])

    def test_export_bundles_definition_version_and_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            envelope = dw.export_query_result(
                [{"id": 1}, {"id": 2}],
                {"name": "by_kind", "sql": "SELECT id FROM events", "version": 7},
                path=path,
            )
            loaded = json.loads(path.read_text(encoding="utf-8"))
            expected = dict(envelope)
            expected.pop("path")
            self.assertEqual(loaded, json.loads(json.dumps(expected)))
            self.assertEqual(envelope["query"]["version"], 7)
            self.assertEqual(envelope["row_count"], 2)
            self.assertEqual(len(envelope["query"]["sha256"]), 64)
            self.assertEqual(envelope["rows_sha256"], dw._digest([{"id": 1}, {"id": 2}]))


class QualityDriftTests(unittest.TestCase):
    """G-1093 / G-1094 / G-1095."""

    def test_dataset_quality_reports_nulls_types_duplicates_freshness(self):
        records = [
            {"id": 1, "value": "a", "ts": "2024-01-01T00:00:00Z"},
            {"id": 1, "value": "a", "ts": "2024-01-01T00:00:00Z"},
            {"id": 2, "value": 7, "ts": None},
        ]
        report = dw.dataset_quality(
            records,
            dataset="events",
            fields=["id", "value", "ts"],
            time_field="ts",
            key_fields=["id"],
            max_age_seconds=10,
            now="2024-06-01T00:00:00Z",
        )
        self.assertEqual(report["duplicates"]["duplicate_records"], 1)
        field_map = {row["field"]: row for row in report["fields"]}
        self.assertEqual(field_map["ts"]["nulls"], 1)
        self.assertEqual(field_map["value"]["type_count"], 2)
        self.assertTrue(report["freshness"]["stale"])
        self.assertIn("mixed_types:value", report["issues"])

    def test_schema_snapshot_diff_and_drift_alerts(self):
        monitor = dw.DriftMonitor()
        baseline = monitor.baseline("feed", _records())
        changed = _records()
        changed[0]["event"]["detail"]["new_field"] = True
        observation = monitor.observe("feed", changed)
        self.assertTrue(observation["changed"])
        self.assertFalse(observation["data_corrected"])
        self.assertEqual(observation["diff"]["added_fields"], ["root.event.detail.new_field"])
        self.assertEqual(observation["alerts"][0]["kind"], "added_field")
        self.assertFalse(observation["alerts"][0]["auto_corrected"])
        self.assertEqual(len(monitor.alerts(acknowledged=False)), 1)
        monitor.acknowledge(observation["alerts"][0]["id"])
        self.assertEqual(monitor.alerts(acknowledged=False), [])
        restored = dw.DriftMonitor.from_dict(monitor.to_dict())
        self.assertEqual(len(restored.alerts()), 1)
        self.assertEqual(restored.alerts()[0]["id"], observation["alerts"][0]["id"])
        self.assertEqual(baseline["source"], "feed")

    def test_schema_diff_detects_type_change(self):
        before = dw.schema_snapshot([{"a": 1}], source="s")
        after = dw.schema_snapshot([{"a": "1"}], source="s")
        diff = dw.schema_diff(before, after)
        self.assertTrue(diff["changed"])
        self.assertEqual(diff["type_changes"][0]["path"], "root.a")


class IngestionOpsTests(unittest.TestCase):
    """G-1096 / G-1097 / G-1098."""

    def test_cost_ledger_by_parser_file_and_lines(self):
        tracker = dw.IngestionCostTracker(cost_per_mb=2.0, cost_per_1k_lines=1.0)
        tracker.record("jsonl", "a.jsonl", lines=1000, bytes_=1_048_576, duration_ms=12.5)
        tracker.record("jsonl", "b.jsonl", lines=500, bytes_=512, duration_ms=2.0)
        report = tracker.report()
        self.assertEqual(report["totals"]["jobs"], 2)
        self.assertEqual(report["totals"]["lines"], 1500)
        self.assertAlmostEqual(report["totals"]["cost_units"], 3.500977, places=6)
        self.assertEqual(report["by_parser"][0]["parser"], "jsonl")
        self.assertEqual(report["by_file"][0]["source_file"], "a.jsonl")

    def test_memory_budget_cancels_job_cooperatively(self):
        budget = dw.MemoryBudget(limit_bytes=10, warn_ratio=0.5)
        job = dw.IngestionJob("import", budget=budget)
        outcome = dw.run_ingestion_job(
            job,
            [{"size": 4}] * 10,
            size_of=lambda item: item["size"],
        )
        self.assertTrue(outcome["cancelled"])
        self.assertIn("memory_budget", outcome["cancel_reason"])
        self.assertEqual(outcome["processed"], 2)
        self.assertLessEqual(outcome["peak_bytes"], 10)
        self.assertTrue(job.to_dict()["cancelled"])

    def test_explicit_cancellation_stops_before_next_item(self):
        job = dw.IngestionJob("import")
        processed = []
        def handler(item, current):
            processed.append(item)
            if item == 2:
                current.cancel("operator")
        outcome = dw.run_ingestion_job(job, [1, 2, 3], handler=handler)
        self.assertEqual(processed, [1, 2])
        self.assertEqual(outcome["cancel_reason"], "operator")

    def test_batches_persist_progress_and_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "progress.json"
            runner = dw.BatchRunner(path, parser_name="demo", batch_size=2)
            items = list(range(5))
            first = runner.run(items, lambda chunk: [value * 2 for value in chunk], total=5)
            self.assertEqual(first["processed"], 5)
            self.assertEqual(first["batch_count"], 3)
            self.assertTrue(path.exists())
            second = runner.run(items, lambda chunk: self.fail("must not reprocess"), total=5)
            self.assertEqual(second["resumed_from"], 5)
            self.assertEqual(second["processed"], 5)
            saved = json.loads(path.read_text(encoding="utf-8"))
            digest = saved.pop("sha256")
            self.assertEqual(digest, dw._digest(saved))
            self.assertEqual(runner.progress()["percent"], 100.0)
            renamed = dw.BatchRunner(path, parser_name="other", batch_size=2)
            self.assertEqual(renamed.progress()["started"], False)


class ParserContractTests(unittest.TestCase):
    """G-1099 / G-1100."""

    def setUp(self):
        self.contract = dw.ParserContract(
            name="demo",
            version="1.2",
            accepts="text",
            output_fields={"id": "int", "label": "str", "note": "optional"},
            max_input_bytes=16,
            max_output_items=10,
            description="Demonstration parser.",
        )

    def test_contract_validates_input_output_and_captures_errors(self):
        ok = dw.invoke_parser(lambda text: {"id": 1, "label": "x"}, "abc", self.contract)
        self.assertEqual(ok.status, "ok")
        self.assertEqual(ok.output, {"id": 1, "label": "x"})
        rejected = dw.invoke_parser(lambda text: {}, "x" * 100, self.contract)
        self.assertEqual(rejected.status, "rejected_input")
        self.assertIn("input_bytes_exceeded", rejected.diagnostics)
        bad = dw.invoke_parser(lambda text: {"id": "wrong"}, "abc", self.contract)
        self.assertEqual(bad.status, "invalid_output")
        self.assertIn("row_0_type:id:str!=int", bad.diagnostics)
        warned = dw.invoke_parser(lambda text: {"id": 1, "label": "x", "unknown": 1}, "abc", self.contract)
        self.assertEqual(warned.status, "ok")
        self.assertIn("row_0_unknown_field:unknown", warned.diagnostics)
        failed = dw.invoke_parser(lambda text: 1 / 0, "abc", self.contract)
        self.assertEqual(failed.status, "error")
        self.assertEqual(dw.ParserContract.from_dict(self.contract.to_dict()).version, "1.2")
        with self.assertRaises(ValueError):
            dw.ParserContract(name="x", version="1", accepts="network", output_fields={"a": "str"})

    def test_generated_documentation_lists_fields_limits_and_example(self):
        markdown = dw.document_parser(self.contract, sample={"id": 1, "label": "x"})
        self.assertIn("# demo v1.2", markdown)
        self.assertIn("| `id` | `int` |", markdown)
        self.assertIn("16 bytes", markdown)
        self.assertIn("Campos não declarados", markdown)
        combined = dw.document_parsers([self.contract])
        self.assertIn("Catálogo de campos dos parsers", combined)
        self.assertIn("# demo v1.2", combined)


class GapClosureTests(unittest.TestCase):
    """Regression tests for the gaps closed in w10-w3-22b."""

    def test_cte_writes_are_rejected_by_sql_console(self):
        for sql in (
            "WITH x AS (SELECT 1) INSERT INTO events VALUES (1)",
            "WITH x AS (SELECT 1) UPDATE events SET id = 1",
            "WITH x AS (SELECT 1) DELETE FROM events",
            "WITH x AS (SELECT 1) REPLACE INTO events VALUES (1)",
        ):
            with self.subTest(sql=sql):
                self.assertFalse(dw.classify_sql(sql).allowed)
                self.assertIn("mutation_blocked", dw.classify_sql(sql).reasons)
        self.assertTrue(dw.classify_sql("WITH x AS (SELECT 1) SELECT * FROM x").allowed)
        self.assertTrue(dw.classify_sql("SELECT update_time FROM events WHERE kind = 'insert'").allowed)
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "copy.sqlite3"
            connection = sqlite3.connect(database)
            connection.execute("CREATE TABLE events (id INTEGER)")
            connection.commit()
            connection.close()
            registry = dw.DatasetRegistry(allow_root=directory)
            registry.register("events", database)
            store = dw.SavedQueryStore(registry)
            with self.assertRaises(ValueError):
                store.save("cte", "WITH x AS (SELECT 1) INSERT INTO events VALUES (1)", "events")

    def test_naive_record_timestamps_honour_explicit_timezone(self):
        naive = [{"t": "2024-01-02T12:00:00"}]  # 15:00Z when read as -03:00
        window = {"start": "2024-01-02T14:00:00Z", "end": "2024-01-02T16:00:00Z"}
        shifted = dw.filter_by_time(naive, "t", tz="-03:00", **window)
        self.assertEqual(shifted["kept_count"], 1)
        aware = [{"t": "2024-01-02T12:00:00-03:00"}]
        self.assertEqual(dw.filter_by_time(aware, "t", tz="-03:00", **window)["kept_count"], 1)
        utc = dw.filter_by_time(
            naive, "t", tz="UTC",
            start="2024-01-02T11:00:00Z", end="2024-01-02T13:00:00Z",
        )
        self.assertEqual(utc["kept_count"], 1)

    def test_inequality_on_multivalued_field_is_negated_equality(self):
        records = [{"tags": [1, 2]}, {"tags": [3]}]
        self.assertEqual(
            [item["index"] for item in dw.run_event_query(records, "tags != 1")["matches"]],
            [1],
        )
        self.assertEqual(
            [item["index"] for item in dw.run_event_query(records, "tags = 1")["matches"]],
            [0],
        )

    def test_quality_missing_counts_records_not_values(self):
        records = [{"a": [{"v": 1}, {"v": 2}, {"v": 3}]}, {"b": 1}]
        report = dw.dataset_quality(records, fields=["a.v", "b"])
        field = next(item for item in report["fields"] if item["field"] == "a.v")
        self.assertEqual(field["present"], 1)
        self.assertEqual(field["value_count"], 3)
        self.assertEqual(field["missing"], 1)
        self.assertGreaterEqual(field["missing"], 0)

    def test_resumed_batches_keep_unique_numbers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "progress.json"
            runner = dw.BatchRunner(path, parser_name="demo", batch_size=2)
            runner.run([1, 2, 3, 4], lambda chunk: chunk)
            runner.run([1, 2, 3, 4, 5, 6], lambda chunk: chunk)
            batches = json.loads(path.read_text(encoding="utf-8"))["batches"]
            self.assertEqual([batch["batch"] for batch in batches], [0, 1, 2])
            self.assertEqual([batch["start"] for batch in batches], [0, 2, 4])

    def test_regex_uses_flags_and_fails_closed_on_unsupported_syntax(self):
        self.assertTrue(dw.regex_search("a\nb", "^b", flags="m")["matched"])
        self.assertFalse(dw.regex_search("a\nb", "^b")["matched"])
        unsupported = dw.regex_search("ab", "ab", flags="x")
        self.assertTrue(unsupported["limited"])
        self.assertEqual(unsupported["reason"], "unsupported_flag")
        backref = dw.regex_search("11", r"(\d)\1")
        self.assertTrue(backref["limited"])
        self.assertEqual(backref["reason"], "pattern_limit")
        self.assertTrue(dw.regex_search("CVE-2024-1234", r"CVE-\d{4}-\d+")["matched"])


if __name__ == "__main__":
    unittest.main()
