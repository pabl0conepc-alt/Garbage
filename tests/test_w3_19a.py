"""G-0904..G-0917: temporal threat hunting over in-memory events.

Every test uses synthetic events and operator-supplied callables. No files are
read, no process is started and no network is touched. G-0901..G-0903 already
have their own suite (``tests/test_hunt_notebook.py``).
"""

import unittest

from garbage_intel import hunt_notebook as hn
from garbage_intel import hunt_timeline as ht


def ev(event_id, source, timestamp, **fields):
    return ht.event(event_id, source, timestamp, **fields)


class TimestampTests(unittest.TestCase):
    def test_g_0908_normalize_keeps_original_value_and_timezone(self):
        item = ev("e1", "host-a", "2024-03-01T08:15:30.250-03:00", precision="ms", timezone="-03:00")
        result = ht.normalize_utc(item)
        self.assertEqual(result["original"], "2024-03-01T08:15:30.250-03:00")
        self.assertEqual(result["original_timezone"], "-03:00")
        self.assertTrue(result["timezone_known"])
        self.assertEqual(result["utc"], "2024-03-01T11:15:30.250000Z")
        self.assertAlmostEqual(result["epoch"], 1709291730.25)
        self.assertEqual(result["notes"], [])

    def test_g_0908_naive_timestamp_is_flagged_not_silently_zoned(self):
        result = ht.normalize_utc(ev("e1", "syslog", "2024-03-01 08:15:30"))
        self.assertFalse(result["timezone_known"])
        self.assertEqual(result["utc"], "2024-03-01T08:15:30.000000Z")
        self.assertTrue(any("no timezone" in note for note in result["notes"]))

    def test_g_0908_declared_offset_applies_to_naive_timestamp(self):
        result = ht.normalize_utc(ev("e1", "app", "2024-03-01T08:15:30", timezone="-03:00"))
        self.assertTrue(result["timezone_known"])
        self.assertEqual(result["utc"], "2024-03-01T11:15:30.000000Z")
        self.assertTrue(any("declared timezone" in note for note in result["notes"]))

    def test_g_0908_numeric_epoch_and_common_log_format(self):
        numeric = ht.normalize_utc(ev("n", "metric", 1709291730))
        self.assertEqual(numeric["utc"], "2024-03-01T11:15:30.000000Z")
        self.assertEqual(numeric["precision"], "second")
        apache = ht.normalize_utc(ev("a", "proxy", "01/Mar/2024:08:15:30 -0300"))
        self.assertEqual(apache["utc"], "2024-03-01T11:15:30.000000Z")
        self.assertEqual(apache["original_timezone"], "-03:00")

    def test_g_0908_conflicting_declared_zone_is_noted(self):
        item = ev("e", "x", "2024-03-01T11:15:30Z", timezone="-03:00")
        self.assertTrue(any("disagrees" in note for note in ht.normalize_utc(item)["notes"]))

    def test_g_0911_uncertainty_interval_follows_real_precision(self):
        cases = (
            ("2024-03-01T00:00:00Z", "second", 1.0),
            ("2024-03-01T00:00:00.100Z", "ms", 0.001),
            ("2024-03-01T00:00Z", "minute", 60.0),
            ("2024-03-01T00:00:00.123456Z", "us", 1e-6),
            ("2024-03-01", "day", 86400.0),
        )
        for timestamp, precision, width in cases:
            with self.subTest(precision=precision):
                item = ev("e", "src", timestamp)
                interval = ht.uncertainty_interval(item)
                self.assertEqual(interval["precision"], precision)
                self.assertAlmostEqual(interval["width_seconds"], width)
                self.assertFalse(interval["inclusive_end"])
                self.assertEqual(interval["start"], ht.normalize_utc(item)["utc"])

    def test_g_0911_sub_microsecond_interval_says_so(self):
        interval = ht.uncertainty_interval(ev("e", "src", "2024-03-01T00:00:00.000000001Z"))
        self.assertEqual(interval["precision"], "ns")
        self.assertIn("microsecond resolution", interval["note"])

    def test_g_0907_timeline_sorted_with_source_precision(self):
        events = [
            ev("late", "b", "2024-03-01T00:00:02Z"),
            ev("early", "a", "2024-03-01T00:00:01.500Z", precision="ms"),
            ev("middle", "a", "2024-03-01T00:00:01Z"),
        ]
        result = ht.render_timeline(events)
        self.assertEqual([row["event_id"] for row in result["events"]], ["middle", "early", "late"])
        self.assertEqual(result["sources"]["a"]["precision_counts"], {"second": 1, "ms": 1})
        self.assertEqual(result["sources"]["b"]["precision_counts"], {"second": 1})
        self.assertEqual(result["sources"]["a"]["timezones"], ["Z"])
        self.assertEqual(result["events"][1]["original"], "2024-03-01T00:00:01.500Z")
        self.assertEqual(result["events"][1]["precision"], "ms")
        self.assertEqual(result["events"][1]["display"], "2024-03-01T00:00:01.500Z")
        self.assertEqual(result["events"][1]["interval"]["width_seconds"], 0.001)

    def test_g_0910_offset_layer_is_reversible_display_only(self):
        events = [ev("e1", "host-a", "2024-03-01T00:00:10Z")]
        layer = ht.create_offset_layer(events, {"host-a": 5.0}, label="host-a ahead")
        entry = layer.entries[0]
        self.assertEqual(entry["utc"], "2024-03-01T00:00:10.000000Z")
        self.assertEqual(entry["display_utc"], "2024-03-01T00:00:15.000000Z")
        self.assertEqual(entry["offset_seconds"], 5.0)
        rendered = ht.render_timeline(events, layer=layer)["events"][0]
        self.assertTrue(rendered["offset_applied"])
        self.assertEqual(rendered["display_utc"], entry["display_utc"])
        reverted = ht.revert_offset_layer(layer)[0]
        self.assertEqual(reverted["display_utc"], entry["utc"])
        self.assertEqual(reverted["offset_seconds"], 0.0)
        self.assertTrue(reverted["reverted"])
        self.assertEqual(ht.normalize_utc(events[0])["utc"], entry["utc"])

    def test_event_validation_rejects_nested_and_nonfinite_fields(self):
        with self.assertRaises(TypeError):
            ht.event("e", "s", "2024-03-01T00:00:00Z", nested={"a": 1})
        with self.assertRaises(ValueError):
            ht.event("e", "s", "2024-03-01T00:00:00Z", value=float("nan"))
        with self.assertRaises(ValueError):
            ht.event("e", "s", "2024-03-01T00:00:00Z", precision="fortnight")
        with self.assertRaises(TypeError):
            ht.parse_timestamp("2024-03-01T00:00:00Z", precision=1)
        with self.assertRaises(ValueError):
            ht.parse_timestamp("not a timestamp")
        with self.assertRaises(ValueError):
            ht.parse_timestamp(1e30)


class GroupingAndSkewTests(unittest.TestCase):
    def test_g_0906_groups_only_present_identifiers(self):
        events = [
            ev("e1", "sysmon", "2024-03-01T00:00:01Z", boot_id="b1", session_id="s1", pid=10, flow_id="f1"),
            ev("e2", "sysmon", "2024-03-01T00:00:02Z", boot_id="b1", session_id="s1", pid=10, flow_id="f1"),
            ev("e3", "net", "2024-03-01T00:00:03Z", flow_id="f2"),
        ]
        grouped = ht.group_by_context(events)
        self.assertEqual(grouped["boot"]["groups"]["b1"]["event_ids"], ("e1", "e2"))
        self.assertEqual(grouped["session"]["groups"]["s1"]["count"], 2)
        self.assertEqual(grouped["process"]["groups"]["10"]["event_ids"], ("e1", "e2"))
        self.assertEqual(grouped["flow"]["group_count"], 2)
        self.assertEqual(grouped["flow"]["missing_event_ids"], ())
        self.assertEqual(grouped["process"]["missing_event_ids"], ("e3",))

    def test_g_0909_detects_consistent_relative_clock_offset(self):
        events = [
            ev("a1", "host-a", "2024-03-01T00:00:05Z"),
            ev("b1", "host-b", "2024-03-01T00:00:00Z"),
            ev("a2", "host-a", "2024-03-01T00:00:15Z"),
            ev("b2", "host-b", "2024-03-01T00:00:10Z"),
        ]
        result = ht.detect_clock_skew(events, [("a1", "b1"), ("b2", "a2")])
        estimate = result["estimates"][0]
        self.assertEqual(estimate["sources"], ["host-a", "host-b"])
        self.assertEqual(estimate["pair_count"], 2)
        self.assertEqual(estimate["relative_offset_seconds"], 5.0)
        self.assertTrue(estimate["skewed"])
        self.assertEqual(result["skewed_source_pairs"], [["host-a", "host-b"]])
        self.assertIn("relative only", estimate["reason"])

    def test_g_0909_single_pair_and_noisy_pairs_do_not_declare_skew(self):
        events = [
            ev("a1", "host-a", "2024-03-01T00:00:05Z"),
            ev("b1", "host-b", "2024-03-01T00:00:00Z"),
            ev("a2", "host-a", "2024-03-01T00:00:10Z"),
            ev("b2", "host-b", "2024-03-01T00:00:10Z"),
        ]
        single = ht.detect_clock_skew(events, [("a1", "b1")])
        self.assertFalse(single["estimates"][0]["skewed"])
        noisy = ht.detect_clock_skew(events, [("a1", "b1"), ("a2", "b2")])
        self.assertFalse(noisy["estimates"][0]["skewed"])
        self.assertEqual(noisy["skewed_source_pairs"], [])

    def test_g_0909_unknown_timezone_pairs_are_skipped(self):
        events = [
            ev("a", "host-a", "2024-03-01T00:00:05Z"),
            ev("b", "host-b", "2024-03-01T00:00:00"),
        ]
        result = ht.detect_clock_skew(events, [("a", "b")])
        self.assertEqual(result["pairs"], [])
        self.assertEqual(result["skipped"][0]["event_id"], "a")
        self.assertEqual(result["estimates"], [])


class ProcessTests(unittest.TestCase):
    def test_g_0912_process_sequences_follow_pid_and_time(self):
        events = [
            ev("a3", "sysmon", "2024-03-01T00:00:09Z", kind="process", pid=20),
            ev("a1", "sysmon", "2024-03-01T00:00:01Z", kind="process", pid=10, parent_pid=4),
            ev("a2", "sysmon", "2024-03-01T00:00:05Z", kind="process", pid=10, parent_pid=4),
        ]
        instances = ht.process_sequences(events)
        self.assertEqual(len(instances), 2)
        first = next(item for item in instances if item.pid == "10")
        self.assertEqual(first.event_ids, ("a1", "a2"))
        self.assertEqual(first.parent_pid, "4")
        self.assertEqual(first.first_seen, "2024-03-01T00:00:01.000000Z")

    def test_g_0913_reused_pid_split_by_gap_and_start_marker(self):
        events = [
            ev("e1", "sysmon", "2024-03-01T00:00:00Z", kind="process", pid=7, parent_pid=1),
            ev("e2", "sysmon", "2024-03-01T00:00:10Z", kind="process", pid=7, parent_pid=1),
            ev("e3", "sysmon", "2024-03-01T00:01:00Z", kind="process", pid=7, parent_pid=1,
               event_type="process_start"),
            ev("e4", "sysmon", "2024-03-01T00:01:05Z", kind="process", pid=7, parent_pid=1),
        ]
        instances = ht.split_process_instances(events, gap_seconds=30)
        self.assertEqual(len(instances), 2)
        self.assertEqual(instances[0].event_ids, ("e1", "e2"))
        self.assertEqual(instances[1].event_ids, ("e3", "e4"))
        self.assertEqual(instances[1].split_reasons, ("time_gap", "start_marker"))

    def test_g_0913_parent_change_and_boot_change_split_instances(self):
        events = [
            ev("e1", "sysmon", "2024-03-01T00:00:00Z", pid=7, parent_pid=1, boot_id="b1"),
            ev("e2", "sysmon", "2024-03-01T00:00:02Z", pid=7, parent_pid=2, boot_id="b1"),
            ev("e3", "sysmon", "2024-03-01T01:00:00Z", pid=7, parent_pid=2, boot_id="b2"),
        ]
        instances = ht.split_process_instances(events)
        self.assertEqual(len(instances), 3)
        self.assertEqual(instances[1].split_reasons, ("parent_change",))
        self.assertEqual(instances[2].split_reasons, ("first_seen",))
        self.assertEqual(instances[2].boot_id, "b2")

    def test_g_0914_correlates_process_and_network_by_pid_time_and_host(self):
        events = [
            ev("p1", "sysmon", "2024-03-01T00:00:00Z", kind="process", pid=10, host="h1", image="curl"),
            ev("n1", "netflow", "2024-03-01T00:00:01Z", kind="network", pid=10, host="h1", dst_ip="8.8.8.8"),
            ev("n2", "netflow", "2024-03-01T00:05:00Z", kind="network", pid=99, dst_ip="1.1.1.1"),
        ]
        result = ht.correlate_network_process(events, tolerance_seconds=2)
        self.assertEqual(result["count"], 1)
        group = result["groups"][0]
        self.assertEqual(group["process_event_ids"], ("p1",))
        self.assertEqual(group["network_event_ids"], ("n1",))
        self.assertIn("pid|h1|10", group["matched_on"])
        self.assertEqual(group["sources"], ["netflow", "sysmon"])
        self.assertEqual(group["time_window"], ["2024-03-01T00:00:00.000000Z", "2024-03-01T00:00:01.000000Z"])

    def test_g_0914_flow_id_matches_without_pid_and_respects_tolerance(self):
        events = [
            ev("p", "edr", "2024-03-01T00:00:00Z", kind="process", pid=1, flow_id="f9"),
            ev("n", "fw", "2024-03-01T00:00:00.500Z", kind="network", flow_id="f9"),
            ev("far", "fw", "2024-03-01T00:10:00Z", kind="network", flow_id="f9"),
        ]
        result = ht.correlate_network_process(events, tolerance_seconds=1)
        self.assertEqual(result["groups"][0]["network_event_ids"], ("n",))
        self.assertEqual(result["count"], 1)

    def test_process_validation(self):
        with self.assertRaises(ValueError):
            ht.split_process_instances([], gap_seconds=0)
        with self.assertRaises(ValueError):
            ht.process_sequences([], pid_key="")
        with self.assertRaises(ValueError):
            ht.correlate_network_process([], max_groups=0)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.events = [ev("e1", "auth", "2024-03-01T00:10:00Z", user="root")]
        self.coverage = ht.SourceCoverage(
            "auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", True
        )
        self.window = ("2024-03-01T00:20:00Z", "2024-03-01T00:30:00Z")

    @staticmethod
    def predicate(item):
        return item.fields.get("user") == "root"

    def test_g_0915_absence_query_requires_complete_coverage(self):
        result = ht.absence_query(self.events, self.coverage, self.window, self.predicate)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["classification"], "not_observed")
        self.assertEqual(result["data_state"], "collected")
        self.assertEqual(result["matched_event_ids"], ())
        self.assertEqual(len(result["coverage_digest"]), 64)

    def test_g_0915_observed_event_is_reported_even_with_incomplete_coverage(self):
        incomplete = ht.SourceCoverage(
            "auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", False
        )
        result = ht.absence_query(
            self.events, incomplete, ("2024-03-01T00:05:00Z", "2024-03-01T00:15:00Z"), self.predicate
        )
        self.assertEqual(result["classification"], "observed")
        self.assertEqual(result["matched_event_ids"], ("e1",))
        self.assertFalse(result["allowed"])

    def test_g_0915_incomplete_coverage_never_claims_absence(self):
        incomplete = ht.SourceCoverage(
            "auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", False
        )
        result = ht.absence_query(self.events, incomplete, self.window, self.predicate)
        self.assertEqual(result["classification"], "indeterminate")
        self.assertFalse(result["allowed"])
        self.assertIn("cannot be concluded", result["explanation"])

    def test_g_0915_declared_gap_makes_window_not_collected(self):
        gapped = ht.SourceCoverage(
            "auth",
            "2024-03-01T00:00:00Z",
            "2024-03-01T01:00:00Z",
            True,
            gaps=(("2024-03-01T00:20:00Z", "2024-03-01T00:40:00Z"),),
        )
        result = ht.absence_query(self.events, gapped, self.window, self.predicate)
        self.assertEqual(result["data_state"], "not_collected")
        self.assertEqual(result["classification"], "unknown")
        self.assertFalse(result["allowed"])

    def test_g_0916_report_distinguishes_not_collected_from_not_observed(self):
        coverages = [
            ht.SourceCoverage("auth", "2024-03-01T00:00:00Z", "2024-03-01T00:30:00Z", True),
            ht.SourceCoverage(
                "auth",
                "2024-03-01T00:00:00Z",
                "2024-03-01T01:00:00Z",
                True,
                gaps=(("2024-03-01T00:20:00Z", "2024-03-01T00:40:00Z"),),
            ),
        ]
        windows = [
            ("2024-03-01T00:00:00Z", "2024-03-01T00:05:00Z"),
            ("2024-03-01T00:25:00Z", "2024-03-01T00:28:00Z"),
        ]
        report = ht.coverage_gap_report(self.events, coverages, windows, self.predicate)
        first = report["reports"][0]
        self.assertEqual(first["data_state"], "collected")
        self.assertEqual(first["event_state"], "not_observed")
        self.assertEqual(report["reports"][2]["data_state"], "collected")
        self.assertEqual(report["reports"][2]["event_state"], "not_observed")
        self.assertEqual(report["reports"][3]["data_state"], "not_collected")
        self.assertEqual(report["reports"][3]["event_state"], "unknown")
        self.assertIn("not_collected", report["legend"])

    def test_coverage_validation(self):
        with self.assertRaises(ValueError):
            ht.SourceCoverage("auth", "2024-03-01T01:00:00Z", "2024-03-01T00:00:00Z", True)
        with self.assertRaises(TypeError):
            ht.SourceCoverage("auth", "2024-03-01T00:00:00Z", "2024-03-01T01:00:00Z", "yes")
        with self.assertRaises(ValueError):
            ht.SourceCoverage(
                "auth",
                "2024-03-01T00:00:00Z",
                "2024-03-01T01:00:00Z",
                True,
                gaps=(("2024-02-28T00:00:00Z", "2024-03-01T00:10:00Z"),),
            )
        with self.assertRaises(TypeError):
            ht.absence_query(self.events, self.coverage, self.window, "user == root")
        with self.assertRaises(ValueError):
            ht.absence_query(self.events, self.coverage, ("a",), self.predicate)


class SlidingWindowTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            ev("e1", "sysmon", 1709251200, pid=1),
            ev("e2", "sysmon", 1709251210, pid=1),
            ev("e3", "net", 1709251220, pid=2),
            ev("e4", "sysmon", 1709251235, pid=3),
        ]

    def test_g_0917_sliding_windows_count_events_per_source_and_key(self):
        result = ht.sliding_window_counts(self.events, window_seconds=20, step_seconds=10, key="pid")
        self.assertEqual([row["count"] for row in result["windows"]], [2, 2, 2, 1])
        self.assertEqual(result["windows"][0]["per_source"], {"sysmon": 2})
        self.assertEqual(result["windows"][0]["per_key"], {"1": 2})
        self.assertEqual(result["windows"][1]["per_key"], {"1": 1, "2": 1})
        self.assertEqual(result["windows"][3]["per_key"], {"3": 1})
        self.assertTrue(result["windows"][0]["start"].endswith("Z"))
        self.assertEqual(result["step_seconds"], 10)
        self.assertEqual(result["key"], "pid")

    def test_g_0917_source_filter_and_truncation_are_explicit(self):
        filtered = ht.sliding_window_counts(self.events, window_seconds=20, step_seconds=10, sources=["net"])
        self.assertEqual(filtered["windows"][0]["per_source"], {"net": 1})
        limited = ht.sliding_window_counts(self.events, window_seconds=20, step_seconds=10, max_windows=2)
        self.assertEqual(limited["count"], 2)
        self.assertTrue(limited["truncated"])
        empty = ht.sliding_window_counts([], window_seconds=5)
        self.assertEqual(empty["windows"], [])

    def test_g_0917_rejects_invalid_windows(self):
        with self.assertRaises(ValueError):
            ht.sliding_window_counts(self.events, window_seconds=0)
        with self.assertRaises(ValueError):
            ht.sliding_window_counts(self.events, window_seconds=10, step_seconds=-1)
        with self.assertRaises(ValueError):
            ht.sliding_window_counts(self.events, window_seconds=10, max_windows=0)
        with self.assertRaises(TypeError):
            ht.sliding_window_counts(self.events, window_seconds=10, key=1)
        with self.assertRaises(ValueError):
            ht.sliding_window_counts(self.events, window_seconds=10, start="2024-03-02T00:00:00Z")


class HypothesisTests(unittest.TestCase):
    def test_g_0904_compare_initial_hypothesis_with_final_evidence(self):
        evidence = [
            ht.Evidence("logon failed three times", "supports", "auth.log:12"),
            ht.Evidence("source host offline", "contradicts", "netflow:7"),
            ht.Evidence("timezone inferred", "neutral", "note"),
        ]
        result = ht.compare_hypothesis("Hipótese: tentativa de acesso.", evidence, conclusion="Parcial.")
        self.assertEqual(result["hypothesis"], "Hipótese: tentativa de acesso.")
        self.assertEqual(result["conclusion"], "Parcial.")
        self.assertEqual(result["verdict"], "mixed")
        self.assertEqual(len(result["supporting_evidence"]), 1)
        self.assertEqual(len(result["contradicting_evidence"]), 1)
        self.assertEqual(len(result["neutral_evidence"]), 1)

    def test_g_0904_all_verdicts(self):
        cases = (
            ([ht.Evidence("a", "supports")], "supported"),
            ([ht.Evidence("b", "contradicts")], "contradicted"),
            ([], "undetermined"),
        )
        for evidence, verdict in cases:
            with self.subTest(verdict=verdict):
                self.assertEqual(ht.compare_hypothesis("h", evidence)["verdict"], verdict)

    def test_g_0905_contradicting_field_exists_even_when_empty(self):
        result = ht.compare_hypothesis("h", [ht.Evidence("only support", "supports")])
        self.assertEqual(result["contradicting_evidence"], [])
        self.assertIn("contradicting_evidence", result)
        with self.assertRaises(ValueError):
            ht.Evidence("x", "ambiguous")
        with self.assertRaises(ValueError):
            ht.Evidence("", "supports")
        with self.assertRaises(ValueError):
            ht.compare_hypothesis("h", [ht.Evidence("x", "supports")] * (ht.MAX_EVIDENCE + 1))

    def test_g_0904_compare_session_reads_notebook_without_mutating_it(self):
        session = hn.new_session("Porta 22", "Hipótese: acesso ao admin.", conclusion="Encerrado.")
        hn.add_query(session, "conte linhas")
        hn.replay_query(session, session.queries[0].query_id, lambda q, d: {"count": 3})
        before = session.to_json()
        result = ht.compare_session(
            session,
            evidence=[ht.Evidence("source com relógio atrasado", "contradicts", "skew:host-a")],
        )
        self.assertEqual(result["session_id"], session.session_id)
        self.assertEqual(result["hypothesis"], session.hypothesis)
        self.assertEqual(result["conclusion"], "Encerrado.")
        self.assertEqual(result["verdict"], "contradicted")
        self.assertTrue(any(item["reference"].startswith("replay:") for item in result["neutral_evidence"]))
        self.assertEqual(session.to_json(), before)
        with self.assertRaises(TypeError):
            ht.compare_session(object())


if __name__ == "__main__":
    unittest.main()
