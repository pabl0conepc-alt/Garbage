"""Offline tests for garbage_intel.temporal_hunt (G-0918..G-0934).

Every fixture is built in memory: no log file, database, parser binary or
network connection is touched.  Timestamps are synthetic and carry no
identifying information.
"""

import copy
import json
import unittest

from garbage_intel import temporal_hunt as th


def ev(timestamp, **fields):
    event = {"timestamp": timestamp}
    event.update(fields)
    return event


class FrequencyAndPeriodicityTests(unittest.TestCase):
    def test_g0918_detects_spike_and_rejects_bad_parameters(self):
        events = []
        for minute in (0, 1, 2):
            events.extend(
                ev(f"2024-01-01T00:{minute:02d}:00Z", event_id=f"s{minute}-{i}") for i in range(4)
            )
        events.extend(ev("2024-01-01T00:03:00Z", event_id=f"spike-{i}") for i in range(20))
        result = th.detect_frequency_shifts(events, bucket_seconds=60, window=3, threshold=2.0)
        self.assertEqual(result["totals"]["events"], 32)
        self.assertEqual(len(result["shifts"]), 1)
        shift = result["shifts"][0]
        self.assertEqual(shift["bucket"], "2024-01-01T00:03:00.000000Z")
        self.assertEqual(shift["direction"], "spike")
        self.assertEqual(shift["baseline"], 4.0)
        self.assertEqual(shift["count"], 20)
        with_gap = th.detect_frequency_shifts(
            events + [ev("2024-01-01T00:05:00Z", event_id="later")],
            bucket_seconds=60, window=3, threshold=2.0,
        )
        drops = [item for item in with_gap["shifts"] if item["direction"] == "drop"]
        self.assertEqual(len(drops), 1)
        self.assertEqual(drops[0]["count"], 1)
        with self.assertRaises(ValueError):
            th.detect_frequency_shifts(events, bucket_seconds=0)

    def test_g0919_compares_task_cadence_between_halves(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="task", task="nightly"),
            ev("2024-01-01T01:00:00Z", kind="task", task="nightly"),
            ev("2024-01-01T02:00:00Z", kind="task", task="nightly"),
            ev("2024-01-01T05:00:00Z", kind="task", task="nightly"),
            ev("2024-01-01T00:00:00Z", kind="task", task="once"),
            ev("2024-01-01T01:00:00Z", kind="task", task="once"),
            ev("2024-01-01T00:30:00Z", kind="process", pid=7),
        ]
        result = th.compare_task_periodicity(events, min_occurrences=3)
        task = result["tasks"][0]
        self.assertEqual(task["task"], "nightly")
        self.assertEqual(task["median_interval_seconds"], 3600.0)
        self.assertEqual(task["recent_interval_seconds"], 7200.0)
        self.assertTrue(task["changed"])
        self.assertEqual(result["totals"]["insufficient_occurrences"], 1)


class AuthenticationTests(unittest.TestCase):
    def test_g0920_groups_by_result_and_mechanism(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="auth", result="success", mechanism="sshd", event_id="a"),
            ev("2024-01-01T00:01:00Z", kind="auth", result="failure", mechanism="sshd", event_id="b"),
            ev("2024-01-01T00:02:00Z", kind="auth", result="success", mechanism="sshd", event_id="c"),
            ev("2024-01-01T00:03:00Z", kind="auth", result="failure", mechanism="kerberos", event_id="d"),
            ev("2024-01-01T00:04:00Z", kind="process", pid=1),
        ]
        result = th.group_auth_events(events)
        self.assertEqual(
            [(item["result"], item["mechanism"], item["count"]) for item in result["groups"]],
            [("failure", "kerberos", 1), ("failure", "sshd", 1), ("success", "sshd", 2)],
        )
        self.assertEqual(result["totals"]["auth_events"], 4)

    def test_g0921_compares_windows_interactive_and_non_interactive(self):
        events = [
            ev("2024-01-01T00:00:00Z", channel="Security", event_id=4624, logon_type=2, result="success"),
            ev("2024-01-01T00:01:00Z", channel="Security", event_id=4624, logon_type=3, result="success"),
            ev("2024-01-01T00:02:00Z", channel="Security", event_id=4625, logon_type=5, result="failure"),
            ev("2024-01-01T00:03:00Z", channel="Security", event_id=4624, logon_type=99),
        ]
        result = th.compare_windows_logons(events)
        by_class = {item["class"]: item for item in result["comparison"]}
        self.assertEqual(by_class["interactive"]["count"], 1)
        self.assertEqual(by_class["non_interactive"]["count"], 2)
        self.assertEqual(by_class["unknown"]["count"], 1)
        self.assertEqual(by_class["interactive"]["results"], {"success": 1})
        self.assertEqual(by_class["non_interactive"]["declared_types"], {"network": 1, "service": 1})

    def test_g0922_orders_authentication_sequence_by_session(self):
        events = [
            ev("2024-01-01T00:01:00Z", kind="auth", session_id="s1", result="failure", mechanism="sshd"),
            ev("2024-01-01T00:00:00Z", kind="auth", session_id="s1", result="success", mechanism="sshd"),
            ev("2024-01-01T00:02:00Z", kind="auth", session_id="s2", result="success", mechanism="kerberos"),
        ]
        result = th.authentication_sequence(events)
        self.assertEqual(result["totals"]["sessions"], 2)
        first = next(item for item in result["sequences"] if item["session"] == "s1")
        self.assertEqual(first["order"], "success -> failure")
        self.assertEqual([step["gap_seconds"] for step in first["steps"]], [None, 60.0])


class ProcessTests(unittest.TestCase):
    def test_g0923_builds_explicit_execution_chain(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="process", process_guid="g0", event_id="e0"),
            ev("2024-01-01T00:01:00Z", kind="process", process_guid="g1", parent_guid="g0", event_id="e1"),
            ev("2024-01-01T00:02:00Z", kind="process", process_guid="g2", parent_guid="g1", event_id="e2"),
        ]
        result = th.build_execution_chain(events)
        self.assertEqual(result["totals"]["links"], 2)
        self.assertEqual(result["cycles"], [])
        self.assertEqual(len(result["chains"]), 1)
        chain = result["chains"][0]
        self.assertEqual(chain["root"], "g0")
        self.assertEqual(chain["nodes"], ["g0", "g1", "g2"])
        self.assertEqual(chain["event_ids"], ["e0", "e1", "e2"])

    def test_g0924_reports_telemetry_gaps(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="process", pid=10, event_id="p0"),
            ev("2024-01-01T00:01:00Z", kind="process", pid=11, event_id="p1"),
            ev("2024-01-01T00:01:10Z", kind="process", pid=12, parent_pid=11, event_id="p2"),
        ]
        result = th.telemetry_gaps(events)
        reasons = {item["event_id"]: item["reason"] for item in result["gaps"]}
        self.assertEqual(reasons, {
            "p0": "missing_parent_reference",
            "p1": "missing_parent_reference",
        })
        self.assertEqual(result["totals"]["known_parent"], 1)
        self.assertEqual(result["totals"]["coverage"], round(1 / 3, 4))

    def test_g0925_pivots_from_alert_to_host_and_network(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="alert", event_id="al"),
            ev("2024-01-01T00:01:00Z", kind="process", event_id="h1"),
            ev("2024-01-01T00:02:00Z", kind="network", event_id="n1"),
            ev("2024-01-01T00:10:00Z", kind="network", event_id="n2"),
        ]
        result = th.temporal_pivot(events, tolerance_seconds=120)
        pivot = result["pivots"][0]
        self.assertEqual(pivot["alert"], "al")
        self.assertEqual([item["event_id"] for item in pivot["matches"]], ["h1", "n1"])
        self.assertEqual(pivot["domains"], ["host", "network"])


class TimelineTests(unittest.TestCase):
    def _plaso(self):
        lines = [
            json.dumps({
                "timestamp": "2024-01-01T00:00:00.000000+00:00",
                "timestamp_desc": "Last Access", "data_type": "fs:stat",
                "parser": "filestat", "parser_version": "20221101",
                "source_version": "plaso-20221101", "display_name": "/tmp/a",
                "message": "a", "event_id": "p1",
            }),
            json.dumps({
                "timestamp": "2024-01-01T00:02:00.000000+00:00",
                "data_type": "fs:stat", "parser": "filestat", "message": "b",
            }),
            json.dumps({"timestamp": "data-invalida", "message": "sem tempo"}),
            "not-json",
        ]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def test_g0926_imports_plaso_preserving_parser_and_source_version(self):
        result = th.import_plaso_timeline(self._plaso())
        self.assertEqual(result["totals"], {"input_entries": 3, "imported": 2, "skipped": 1})
        first = result["events"][0]
        self.assertEqual(first["provenance"], {
            "system": "plaso", "parser": "filestat", "parser_version": "20221101",
            "source_version": "plaso-20221101",
        })
        self.assertEqual(first["timestamp"], "2024-01-01T00:00:00.000000Z")
        self.assertEqual(first["raw"]["parser_version"], "20221101")
        self.assertEqual(result["events"][1]["provenance"]["parser_version"], "unknown")

    def test_g0927_compares_timelines_without_mixing_provenance(self):
        plaso = th.import_plaso_timeline(self._plaso())["events"]
        internal = [
            ev("2024-01-01T00:00:10Z", message="a", provenance={"system": "internal"}),
            ev("2024-01-01T00:05:00Z", message="c", provenance={"system": "internal"}),
        ]
        result = th.compare_timelines(plaso, internal, tolerance_seconds=30)
        self.assertTrue(result["provenance_separate"])
        self.assertEqual(result["totals"]["matches"], 1)
        self.assertEqual(len(result["plaso_only"]), 1)
        self.assertEqual(len(result["internal_only"]), 1)
        match = result["matches"][0]
        self.assertEqual(match["plaso"]["origin"], "plaso")
        self.assertEqual(match["internal"]["origin"], "internal")
        self.assertEqual(match["delta_seconds"], 10.0)
        self.assertEqual(match["plaso"]["provenance"]["system"], "plaso")
        self.assertEqual(match["internal"]["provenance"]["system"], "internal")

    def test_g0928_imports_timesketch_annotations(self):
        payload = {"objects": [
            {
                "timestamp": "2024-01-01T00:00:00Z", "message": "evento",
                "labels": ["suspicious", "review"], "comment": "nota externa",
                "sketch_id": 7, "event_id": 99,
            },
            {"timestamp": "invalid", "message": "descartado"},
        ]}
        result = th.import_timesketch_results(payload, case_id="CASE-1")
        self.assertEqual(result["totals"], {"events": 1, "annotations": 1})
        annotation = result["annotations"][0]
        self.assertEqual(annotation["case_id"], "CASE-1")
        self.assertEqual(annotation["external_ref"], "timesketch:7/99")
        self.assertEqual(annotation["labels"], ["suspicious", "review"])
        self.assertEqual(result["events"][0]["provenance"]["sketch_id"], "7")

    def test_g0929_filters_plaso_by_preset_parser_and_window(self):
        events = th.import_plaso_timeline(json.dumps([
            {"timestamp": "2024-01-01T00:00:00Z", "message": "a", "parser": "filestat",
             "data_type": "fs:stat"},
            {"timestamp": "2024-01-01T00:10:00Z", "message": "b", "parser": "winexec",
             "data_type": "sysmon:1"},
            {"timestamp": "2024-01-01T00:20:00Z", "message": "c", "parser": "filestat",
             "data_type": "fs:stat"},
        ]))["events"]
        filesystem = th.filter_plaso(events, preset="filesystem")
        self.assertEqual(filesystem["totals"]["matched"], 2)
        windowed = th.filter_plaso(events, preset="filesystem", start="2024-01-01T00:00:00Z",
                                   end="2024-01-01T00:05:00Z")
        self.assertEqual([item["message"] for item in windowed["events"]], ["a"])
        by_parser = th.filter_plaso(events, parsers=["winexec"])
        self.assertEqual([item["message"] for item in by_parser["events"]], ["b"])
        with self.assertRaises(ValueError):
            th.filter_plaso(events, preset="inexistente")
        with self.assertRaises(ValueError):
            th.filter_plaso(events, start="2024-01-02T00:00:00Z", end="2024-01-01T00:00:00Z")

    def test_g0930_records_declared_parser_versions_only(self):
        payload = json.dumps([
            {"timestamp": "2024-01-01T00:00:00Z", "parser": "filestat", "parser_version": "20221101"},
            {"timestamp": "2024-01-01T00:01:00Z", "parser": "filestat", "parser_version": "20221101"},
            {"timestamp": "2024-01-01T00:02:00Z", "parser": "winexec"},
        ])
        result = th.record_parser_versions(th.import_plaso_timeline(payload)["events"])
        parsers = {item["parser"]: item for item in result["parsers"]}
        self.assertEqual(parsers["filestat"]["versions"], ["20221101"])
        self.assertEqual(parsers["filestat"]["events"], 2)
        self.assertEqual(parsers["winexec"]["versions"], ["unknown"])
        self.assertEqual(result["totals"]["without_declared_version"], 1)


class AnnotationAndGroupingTests(unittest.TestCase):
    def test_g0931_annotates_event_without_mutating_it(self):
        event = ev("2024-01-01T00:00:00Z", event_id="e1", message="original",
                   provenance={"system": "plaso"})
        snapshot = copy.deepcopy(event)
        result = th.annotate_event(
            event, category="review", reason="necessita revisão",
            evidence_ref="EV-123", annotated_at="2024-01-02T00:00:00Z",
        )
        self.assertEqual(result["event_id"], "e1")
        self.assertEqual(result["annotation"]["category"], "review")
        self.assertEqual(result["annotation"]["evidence_ref"], "EV-123")
        self.assertEqual(result["annotation"]["annotated_at"], "2024-01-02T00:00:00Z")
        self.assertEqual(result["annotation"]["event_provenance"], {"system": "plaso"})
        self.assertEqual(event, snapshot)
        with self.assertRaises(ValueError):
            th.annotate_event(event, category="inexistente", reason="x", evidence_ref="EV-1")
        with self.assertRaises(ValueError):
            th.annotate_event(event, category="review", reason="", evidence_ref="EV-1")
        with self.assertRaises(ValueError):
            th.annotate_event(event, category="review", reason="x", evidence_ref="")

    def test_g0932_reviews_timezone_divergence(self):
        events = [
            ev("2024-01-01T00:00:00-03:00", source="host-a", timezone="UTC"),
            ev("2024-01-01T00:01:00-03:00", source="host-a", timezone="-03:00"),
            ev("2024-01-01T00:02:00-03:00", source="host-b", timezone="Mars/Olympus"),
        ]
        result = th.review_timezone_divergence(events)
        self.assertEqual(result["totals"]["sources"], 2)
        self.assertEqual(len(result["divergences"]), 1)
        divergence = result["divergences"][0]
        self.assertEqual(divergence["source"], "host-a")
        self.assertEqual(divergence["offsets_minutes"], [-180, 0])
        self.assertEqual(divergence["difference_minutes"], 180)
        self.assertTrue(divergence["requires_review"])
        self.assertEqual(result["totals"]["unresolved_declarations"], 1)
        filtered = th.review_timezone_divergence(events, source="host-b")
        self.assertEqual(filtered["divergences"], [])

    def test_g0933_detects_duplicates_by_native_id_and_raw_content(self):
        events = [
            ev("2024-01-01T00:00:00Z", event_id="X", message="same"),
            ev("2024-01-01T00:01:00Z", event_id="X", message="other"),
            ev("2024-01-01T00:02:00Z", event_id="Y", message="same"),
            ev("2024-01-01T00:03:00Z", event_id="Z", message="unique"),
        ]
        result = th.detect_event_duplicates(events)
        self.assertEqual(result["by_native_id"][0]["native_id"], "X")
        self.assertEqual(result["by_native_id"][0]["count"], 2)
        self.assertEqual(len(result["by_raw_content"]), 1)
        self.assertEqual(result["by_raw_content"][0]["count"], 2)
        self.assertIn("X", result["overlapping_event_ids"])
        without_content = th.detect_event_duplicates(events, include_content=False)
        self.assertEqual(without_content["by_raw_content"], [])

    def test_g0934_groups_events_by_signature_and_time(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="process", event_id="p1"),
            ev("2024-01-01T00:00:30Z", kind="process", event_id="p2"),
            ev("2024-01-01T00:05:00Z", kind="network", event_id="n1"),
            ev("2024-01-01T00:05:20Z", kind="network", event_id="n2"),
            ev("2024-01-01T00:10:00Z", kind="process", event_id="p3"),
            ev("sem-data", kind="process"),
        ]
        result = th.group_by_temporal_signature(events, tolerance_seconds=60,
                                                signature_fields=("kind",))
        self.assertEqual([item["signature"] for item in result["groups"]],
                         [["process"], ["network"]])
        self.assertEqual(result["groups"][0]["members"], ["p1", "p2"])
        self.assertEqual(result["totals"]["undated"], 1)


class SharedBehaviourTests(unittest.TestCase):
    def test_json_text_and_wrappers_are_accepted(self):
        events = [ev("2024-01-01T00:00:00Z", kind="auth", result="success", mechanism="sshd")]
        as_json = json.dumps(events)
        as_wrapper = {"events": events}
        self.assertEqual(
            th.group_auth_events(events)["totals"],
            th.group_auth_events(as_json)["totals"],
        )
        self.assertEqual(
            th.group_auth_events(events)["totals"],
            th.group_auth_events(as_wrapper)["totals"],
        )

    def test_results_are_deterministic_and_inputs_are_not_mutated(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="alert", event_id="a"),
            ev("2024-01-01T00:00:10Z", kind="process", pid=1, parent_pid=2, event_id="p"),
            ev("2024-01-01T00:01:00Z", kind="auth", result="failure", mechanism="sshd", event_id="l"),
        ]
        snapshot = copy.deepcopy(events)
        functions = (
            th.detect_frequency_shifts,
            th.compare_task_periodicity,
            th.group_auth_events,
            th.compare_windows_logons,
            th.authentication_sequence,
            th.build_execution_chain,
            th.telemetry_gaps,
            th.temporal_pivot,
            th.import_plaso_timeline,
            th.record_parser_versions,
            th.review_timezone_divergence,
            th.detect_event_duplicates,
            th.group_by_temporal_signature,
        )
        for function in functions:
            first = function(events)
            second = function(events)
            self.assertEqual(json.dumps(first, sort_keys=True, default=str),
                             json.dumps(second, sort_keys=True, default=str))
        self.assertEqual(events, snapshot)

    def test_input_and_output_bounds_are_enforced(self):
        events = [ev("2024-01-01T00:00:00Z", message="x") for _ in range(20_001)]
        self.assertEqual(th.import_plaso_timeline(events)["totals"]["input_entries"], 20_000)
        with self.assertRaises(ValueError):
            th.detect_frequency_shifts(events, window=0)
        with self.assertRaises(ValueError):
            th.group_by_temporal_signature(events, tolerance_seconds=0)
        with self.assertRaises(ValueError):
            th.filter_plaso(events, parsers=123)
        with self.assertRaises(TypeError):
            th.annotate_event("not-an-event", category="review", reason="x", evidence_ref="EV-1")


class GapRegressionTests(unittest.TestCase):
    """Regressions for gaps found while closing the G-0918..G-0934 block."""

    def test_gap_g0923_reports_explicit_cycles(self):
        cycle = [
            ev("2024-01-01T00:00:00Z", kind="process", process_guid="gA", parent_guid="gB", event_id="A"),
            ev("2024-01-01T00:01:00Z", kind="process", process_guid="gB", parent_guid="gA", event_id="B"),
        ]
        result = th.build_execution_chain(cycle)
        self.assertEqual(result["cycles"], ["gA", "gB"])

        declared_children = [
            ev("2024-01-01T00:00:00Z", kind="process", process_guid="gR", children=["gC"], event_id="R"),
            ev("2024-01-01T00:01:00Z", kind="process", process_guid="gC", parent_guid="gR",
               children=["gR"], event_id="C"),
        ]
        self.assertIn("gR", th.build_execution_chain(declared_children)["cycles"])

        acyclic = [
            ev("2024-01-01T00:00:00Z", kind="process", process_guid="g0", event_id="e0"),
            ev("2024-01-01T00:01:00Z", kind="process", process_guid="g1", parent_guid="g0", event_id="e1"),
        ]
        self.assertEqual(th.build_execution_chain(acyclic)["cycles"], [])

    def test_gap_g0924_self_parent_by_pid(self):
        events = [
            ev("2024-01-01T00:00:00Z", kind="process", pid=10, parent_pid=10, event_id="pid-self"),
            ev("2024-01-01T00:01:00Z", kind="process", process_guid="g1", parent_guid="g1",
               event_id="guid-self"),
        ]
        reasons = {item["event_id"]: item["reason"] for item in th.telemetry_gaps(events)["gaps"]}
        self.assertEqual(reasons["pid-self"], "self_parent")
        self.assertEqual(reasons["guid-self"], "self_parent")

    def test_gap_g0931_returns_totals_like_every_helper(self):
        result = th.annotate_event(
            ev("2024-01-01T00:00:00Z", event_id="e1"),
            category="review", reason="motivo", evidence_ref="EV-1",
        )
        self.assertFalse({"analysis", "totals", "notes"}.difference(result))
        self.assertEqual(result["totals"], {"events": 1, "annotations": 1})

    def test_gap_g0932_flags_declaration_against_timestamp_offset(self):
        events = [
            ev("2024-01-01T00:00:00-03:00", source="host-x", timezone="UTC", event_id="t1"),
        ]
        divergences = th.review_timezone_divergence(events)["divergences"]
        self.assertEqual(len(divergences), 1)
        self.assertEqual(divergences[0]["source"], "host-x")
        self.assertEqual(divergences[0]["declared_timezones"], ["UTC"])
        self.assertEqual(divergences[0]["offsets_minutes"], [-180, 0])
        self.assertTrue(divergences[0]["requires_review"])

        same = th.review_timezone_divergence([
            ev("2024-01-01T00:00:00+00:00", source="host-z", timezone="UTC", event_id="t2"),
        ])
        self.assertEqual(same["divergences"], [])
        undeclared = th.review_timezone_divergence([
            ev("2024-01-01T00:00:00-03:00", source="host-w", event_id="t3"),
        ])
        self.assertEqual(undeclared["divergences"], [])


if __name__ == "__main__":
    unittest.main()
