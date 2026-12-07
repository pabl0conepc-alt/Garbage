"""Testes do lote G02 — grupo G (hunting, resposta a incidentes e monitoramento).

Fixtures sintéticas em memória, sem rede ao vivo. Cobre hunt_anomaly,
hunt_correlation, hunt_hypothesis, sigma_validator_cand_g1 e
custody_cand_g1.
"""

import hashlib
import json
import math
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import custody_cand_g1 as custody
from garbage_intel.modules import hunt_anomaly as anomaly
from garbage_intel.modules import hunt_correlation as corr
from garbage_intel.modules import hunt_hypothesis as hypo
from garbage_intel.modules import sigma_validator_cand_g1 as sigma


# ---------------------------------------------------------------------------
# hunt_anomaly
# ---------------------------------------------------------------------------

class TestVolumeSpikeDrop(unittest.TestCase):
    def test_spike_detected(self):
        spikes = anomaly.detect_volume_spike([10, 10, 11, 9, 10, 100, 10])
        self.assertEqual(len(spikes), 1)
        self.assertEqual(spikes[0]["index"], 5)
        self.assertEqual(spikes[0]["value"], 100)
        self.assertGreaterEqual(spikes[0]["z_score"], 3.0)

    def test_no_spike_in_flat_series(self):
        self.assertEqual(anomaly.detect_volume_spike([10, 10, 10, 10, 10, 10]), [])

    def test_spike_empty_series_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_volume_spike([])

    def test_spike_non_numeric_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_volume_spike([1, 2, "x", 4, 5, 6])

    def test_spike_bad_threshold_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_volume_spike([1, 2, 3, 4, 5, 6], threshold_z=0)

    def test_drop_detected(self):
        drops = anomaly.detect_volume_drop([100, 101, 99, 100, 102, 5, 100])
        self.assertEqual(len(drops), 1)
        self.assertEqual(drops[0]["index"], 5)
        self.assertAlmostEqual(drops[0]["drop_ratio"], 0.05, places=2)

    def test_no_drop_when_values_stay_high(self):
        self.assertEqual(anomaly.detect_volume_drop([100, 101, 99, 100, 102, 98]), [])

    def test_drop_bad_ratio_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_volume_drop([1, 2, 3, 4, 5, 6], drop_ratio=1.5)


class TestPeriodicitySeasonal(unittest.TestCase):
    def test_periodicity_break(self):
        breaks = anomaly.detect_periodicity_break([10, 20, 10, 20, 10, 50], period=2)
        self.assertEqual([b["index"] for b in breaks], [5])
        self.assertAlmostEqual(breaks[0]["deviation"], 1.5)

    def test_periodicity_regular_series(self):
        self.assertEqual(
            anomaly.detect_periodicity_break([10, 20, 10, 20, 10, 20], period=2), [])

    def test_periodicity_short_series_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_periodicity_break([1, 2], period=5)

    def test_seasonal_deviation(self):
        series = [10, 20, 30, 10, 20, 30, 10, 20, 60]
        devs = anomaly.detect_seasonal_deviation(series, season_length=3)
        self.assertEqual([d["index"] for d in devs], [8])
        self.assertEqual(devs[0]["season_position"], 2)

    def test_seasonal_needs_two_cycles(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_seasonal_deviation([1, 2, 3, 4], season_length=3)

    def test_forecast_linear(self):
        self.assertEqual(anomaly.forecast_expected_volume([10, 20, 30], periods=2), [40.0, 50.0])

    def test_forecast_flat_series(self):
        self.assertEqual(anomaly.forecast_expected_volume([5, 5, 5, 5]), [5.0])

    def test_forecast_too_short_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.forecast_expected_volume([7])

    def test_forecast_negative_clamped(self):
        result = anomaly.forecast_expected_volume([100, 50, 10], periods=3)
        self.assertTrue(all(v >= 0 for v in result))


class TestRollingStats(unittest.TestCase):
    def test_rolling_zscore(self):
        scores = anomaly.compute_rolling_zscore([10, 11, 9, 10, 12, 20], window=5)
        self.assertEqual(scores[:5], [None] * 5)
        self.assertIsNotNone(scores[5])
        self.assertGreater(scores[5], 3.0)

    def test_rolling_zscore_bad_window_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.compute_rolling_zscore([1, 2, 3], window=1)

    def test_rolling_median_robust_to_spike(self):
        baseline = anomaly.compute_rolling_median_baseline([1, 2, 100, 3, 4], window=3)
        self.assertEqual(baseline, [1.0, 1.5, 2.0, 3.0, 4.0])

    def test_rolling_median_single_point(self):
        self.assertEqual(anomaly.compute_rolling_median_baseline([7]), [7.0])


class TestSlowAndLow(unittest.TestCase):
    def test_runs_detected(self):
        runs = anomaly.detect_slow_and_low_activity([0, 2, 3, 1, 0, 50, 2, 2, 2], threshold=5)
        self.assertEqual(len(runs), 2)
        self.assertEqual((runs[0]["start_index"], runs[0]["end_index"]), (1, 3))
        self.assertEqual(runs[1]["length"], 3)
        self.assertEqual(runs[1]["total"], 6)

    def test_no_run_below_min_count(self):
        self.assertEqual(
            anomaly.detect_slow_and_low_activity([0, 2, 3, 0], threshold=5), [])

    def test_negative_threshold_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_slow_and_low_activity([1, 2], threshold=-1)


class TestBeaconing(unittest.TestCase):
    def test_regular_beaconing(self):
        runs = anomaly.detect_beaconing_intervals([0, 60, 120, 180, 240, 300])
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["count"], 6)
        self.assertEqual(runs[0]["median_interval"], 60)

    def test_irregular_no_beaconing(self):
        self.assertEqual(
            anomaly.detect_beaconing_intervals([0, 60, 200, 210, 400, 900]), [])

    def test_unsorted_timestamps_raise(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_beaconing_intervals([0, 100, 50])

    def test_regularity_perfect_score(self):
        result = anomaly.score_beacon_regularity([0, 60, 120, 180])
        self.assertEqual(result["score"], 1.0)
        self.assertEqual(result["median_interval"], 60)

    def test_regularity_chaotic_low_score(self):
        result = anomaly.score_beacon_regularity([0, 10, 100, 110, 500])
        self.assertLess(result["score"], 0.5)

    def test_regularity_needs_two_timestamps(self):
        with self.assertRaises(ValidationError):
            anomaly.score_beacon_regularity([42])

    def test_jittered_beaconing(self):
        stamps = [0, 60, 132, 186, 252, 306]  # intervalos 60, 72, 54, 66, 54
        runs = anomaly.detect_jittered_beaconing(stamps, jitter=0.3)
        self.assertEqual(len(runs), 1)
        self.assertTrue(runs[0]["jittered"])
        # O mesmo sinal escapa do limiar fixo de 10%.
        self.assertEqual(anomaly.detect_beaconing_intervals(stamps, tolerance=0.1), [])

    def test_jittered_bad_jitter_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_jittered_beaconing([0, 60, 120, 180, 240], jitter=1.5)

    def test_dns_beaconing(self):
        queries = [
            {"domain": "evil.example", "timestamp": t}
            for t in [0, 60, 120, 180, 240, 300]
        ] + [
            {"domain": "other.example", "timestamp": t}
            for t in [0, 17, 90, 400, 401, 900]
        ]
        findings = anomaly.detect_dns_beaconing(queries)
        by_domain = {f["domain"]: f for f in findings}
        self.assertTrue(by_domain["evil.example"]["beacon"])
        self.assertFalse(by_domain["other.example"]["beacon"])

    def test_dns_beaconing_bad_query_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_dns_beaconing([{"domain": "x.example"}])

    def test_heartbeat_anomalies(self):
        found = anomaly.detect_heartbeat_anomalies(
            [0, 60, 120, 300, 360, 365], expected_interval=60)
        by_type = {a["type"]: a for a in found}
        self.assertEqual(by_type["missing"]["missed_count"], 2)
        self.assertEqual(by_type["early"]["gap"], 5)

    def test_heartbeat_regular_ok(self):
        self.assertEqual(
            anomaly.detect_heartbeat_anomalies([0, 60, 120, 180], expected_interval=60), [])

    def test_heartbeat_bad_interval_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_heartbeat_anomalies([0, 60], expected_interval=0)


class TestRareAndNewValues(unittest.TestCase):
    def test_rare_value_surge(self):
        surges = anomaly.detect_rare_value_surge(
            ["a", "a", "a", "b"], {"a": 1, "b": 10})
        self.assertEqual([s["value"] for s in surges], ["a"])
        self.assertEqual(surges[0]["ratio"], 3.0)

    def test_rare_value_surge_new_value(self):
        surges = anomaly.detect_rare_value_surge(["c", "c", "c"], {})
        self.assertEqual(len(surges), 1)
        self.assertTrue(math.isinf(surges[0]["ratio"]))

    def test_rare_value_surge_below_min_count(self):
        self.assertEqual(
            anomaly.detect_rare_value_surge(["a", "a"], {"a": 0}), [])

    def test_rare_value_bad_baseline_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_rare_value_surge(["a"], {"a": -1})

    def test_new_value_appearance(self):
        found = anomaly.detect_new_value_appearance([1, 2, 3, 2, 4], known_values={1, 2})
        self.assertEqual(found, [{"value": 3, "first_index": 2}, {"value": 4, "first_index": 4}])

    def test_new_value_none_new(self):
        self.assertEqual(
            anomaly.detect_new_value_appearance([1, 2], known_values={1, 2}), [])

    def test_value_disappearance(self):
        gone = anomaly.detect_value_disappearance([1, 2, 3], expected_values=[2, 4, 5])
        self.assertEqual([g["value"] for g in gone], [4, 5])

    def test_value_disappearance_none_missing(self):
        self.assertEqual(
            anomaly.detect_value_disappearance([1, 2], expected_values=[1, 2]), [])


class TestComparisonsAndCalendar(unittest.TestCase):
    def test_day_over_day(self):
        result = anomaly.compare_day_over_day_series([10, 20, 30], [10, 20, 60])
        self.assertEqual(result["anomalous_count"], 1)
        self.assertAlmostEqual(result["points"][2]["deviation"], -0.5)
        self.assertAlmostEqual(result["max_deviation"], 0.5)

    def test_day_over_day_length_mismatch_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.compare_day_over_day_series([1, 2], [1, 2, 3])

    def test_week_over_week(self):
        result = anomaly.compare_week_over_week_series([100, 100], [100, 150])
        self.assertEqual(result["anomalous_count"], 1)

    def test_weekend_anomaly(self):
        weekdays = [98, 100, 102, 99, 101, 100, 98, 102, 100, 101]
        result = anomaly.detect_weekend_anomaly(weekdays, [200, 210])
        self.assertTrue(result["anomalous"])
        self.assertEqual(result["direction"], "alta")

    def test_weekend_normal(self):
        result = anomaly.detect_weekend_anomaly([100, 100, 100, 100], [100, 101])
        self.assertFalse(result["anomalous"])

    def test_holiday_baseline_shift(self):
        result = anomaly.detect_holiday_baseline_shift(
            [100, 100, 100, 100, 50, 50], holiday_indices=[4, 5])
        self.assertTrue(result["shifted"])
        self.assertAlmostEqual(result["shift_ratio"], -0.5)

    def test_holiday_index_out_of_range_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_holiday_baseline_shift([1, 2, 3], holiday_indices=[9])

    def test_holiday_no_indices_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detect_holiday_baseline_shift([1, 2, 3], holiday_indices=[])


class TestSeriesShape(unittest.TestCase):
    def test_smooth_series_noise(self):
        self.assertEqual(
            anomaly.smooth_series_noise([1, 2, 3, 4, 5], window=3),
            [1.0, 1.5, 2.0, 3.0, 4.0])

    def test_smooth_bad_window_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.smooth_series_noise([1, 2, 3], window=0)

    def test_detrend_linear_series(self):
        residuals = anomaly.detrend_series_values([2, 4, 6, 8])
        self.assertTrue(all(abs(r) < 1e-9 for r in residuals))

    def test_detrend_residuals_sum_to_zero(self):
        residuals = anomaly.detrend_series_values([1, 3, 2, 4])
        self.assertAlmostEqual(sum(residuals), 0.0, places=9)

    def test_detrend_too_short_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.detrend_series_values([5])

    def test_series_volatility(self):
        result = anomaly.compute_series_volatility([10, 20, 30])
        self.assertEqual(result["mean"], 20.0)
        self.assertAlmostEqual(result["std"], 8.1649658, places=5)
        self.assertEqual(result["min"], 10)
        self.assertEqual(result["max"], 30)
        self.assertEqual(result["range"], 20)
        self.assertEqual(result["count"], 3)

    def test_outliers_iqr(self):
        found = anomaly.flag_series_outliers([1, 2, 3, 4, 5, 100])
        self.assertEqual([o["index"] for o in found], [5])
        self.assertEqual(found[0]["method"], "iqr")

    def test_outliers_zscore(self):
        found = anomaly.flag_series_outliers(
            [10] * 10 + [50], method="zscore", threshold=2.0)
        self.assertEqual([o["index"] for o in found], [10])
        self.assertGreater(found[0]["z_score"], 2.0)

    def test_outliers_none(self):
        self.assertEqual(anomaly.flag_series_outliers([10, 11, 10, 11, 10]), [])

    def test_outliers_bad_method_raises(self):
        with self.assertRaises(ValidationError):
            anomaly.flag_series_outliers([1, 2, 3], method="mad")


# ---------------------------------------------------------------------------
# hunt_correlation
# ---------------------------------------------------------------------------

def _event(event_id, **fields):
    event = {"id": event_id, "timestamp": 1000}
    event.update(fields)
    return event


class TestAttackGraphAndSessions(unittest.TestCase):
    def test_build_attack_graph(self):
        events = [
            _event("e1", type="logon", host="h1", user="ana",
                   indicators=["10.0.0.1"]),
            _event("e2", type="dns", host="h1", user="ana",
                   indicators=["10.0.0.1", "evil.example"]),
        ]
        graph = corr.build_attack_graph(events)
        kinds = {n["kind"] for n in graph["nodes"]}
        self.assertEqual(kinds, {"event", "host", "user", "indicator"})
        self.assertEqual(graph["node_count"], 6)
        relations = {e["relation"] for e in graph["edges"]}
        self.assertEqual(relations, {"on_host", "by_user", "involves"})

    def test_build_attack_graph_empty(self):
        graph = corr.build_attack_graph([])
        self.assertEqual(graph["node_count"], 0)
        self.assertEqual(graph["edge_count"], 0)

    def test_build_attack_graph_bad_input_raises(self):
        with self.assertRaises(ValidationError):
            corr.build_attack_graph("não é lista")

    def test_link_events_by_session_id(self):
        events = [
            _event("e1", session_id="s1", host="h1"),
            _event("e2", session_id="s1", host="h2"),
            _event("e3", session_id="s2", host="h1"),
            _event("e4", host="h1"),
        ]
        groups = corr.link_events_by_session_id(events)
        self.assertEqual(len(groups), 2)
        s1 = next(g for g in groups if g["session_id"] == "s1")
        self.assertEqual(s1["event_ids"], ["e1", "e2"])
        self.assertEqual(s1["hosts"], ["h1", "h2"])

    def test_link_events_by_session_id_none(self):
        self.assertEqual(corr.link_events_by_session_id([_event("e1")]), [])


class TestLogonProcessDnsFile(unittest.TestCase):
    def test_correlate_logon_to_process_session(self):
        logons = [_event("l1", host="h1", user="ana", session_id="s1", timestamp=1000)]
        procs = [_event("p1", host="h1", user="ana", session_id="s1",
                        timestamp=1010, name="cmd.exe")]
        links = corr.correlate_logon_to_process(logons, procs)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["match"], "session")
        self.assertEqual(links[0]["delta_seconds"], 10)

    def test_correlate_logon_to_process_host_time(self):
        logons = [_event("l1", host="h1", user="ana", timestamp=1000)]
        procs = [_event("p1", host="h1", user="ana", timestamp=1100)]
        links = corr.correlate_logon_to_process(logons, procs)
        self.assertEqual(links[0]["match"], "host_time")

    def test_correlate_logon_to_process_outside_window(self):
        logons = [_event("l1", host="h1", user="ana", timestamp=1000)]
        procs = [_event("p1", host="h1", user="ana", timestamp=5000)]
        self.assertEqual(corr.correlate_logon_to_process(logons, procs), [])

    def test_correlate_dns_to_connection(self):
        queries = [_event("q1", domain="evil.example", host="h1", timestamp=1000)]
        conns = [_event("c1", domain="evil.example", host="h1", timestamp=1030)]
        links = corr.correlate_dns_to_connection(queries, conns)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["delta_seconds"], 30)

    def test_correlate_dns_wrong_domain(self):
        queries = [_event("q1", domain="a.example", timestamp=1000)]
        conns = [_event("c1", domain="b.example", timestamp=1010)]
        self.assertEqual(corr.correlate_dns_to_connection(queries, conns), [])

    def test_correlate_dns_missing_domain_raises(self):
        with self.assertRaises(ValidationError):
            corr.correlate_dns_to_connection([_event("q1", timestamp=1000)], [])

    def test_correlate_file_write_to_execution(self):
        writes = [_event("w1", path="/tmp/x.sh", host="h1", timestamp=1000)]
        execs = [_event("x1", path="/tmp/x.sh", host="h1", timestamp=1200)]
        links = corr.correlate_file_write_to_execution(writes, execs)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["delta_seconds"], 200)

    def test_correlate_file_write_different_host(self):
        writes = [_event("w1", path="/tmp/x.sh", host="h1", timestamp=1000)]
        execs = [_event("x1", path="/tmp/x.sh", host="h2", timestamp=1200)]
        self.assertEqual(corr.correlate_file_write_to_execution(writes, execs), [])


class TestProcessTree(unittest.TestCase):
    PROCS = [
        {"pid": 1, "ppid": None},
        {"pid": 2, "ppid": 1},
        {"pid": 3, "ppid": 1},
        {"pid": 4, "ppid": 2},
        {"pid": 5, "ppid": 3},
    ]

    def test_common_ancestor(self):
        self.assertEqual(corr.find_common_ancestor_process(4, 5, self.PROCS), 1)
        self.assertEqual(corr.find_common_ancestor_process(4, 2, self.PROCS), 1)

    def test_common_ancestor_none(self):
        procs = [{"pid": 1, "ppid": None}, {"pid": 2, "ppid": None}]
        self.assertIsNone(corr.find_common_ancestor_process(1, 2, procs))

    def test_common_ancestor_unknown_pid_raises(self):
        with self.assertRaises(ValidationError):
            corr.find_common_ancestor_process(4, 99, self.PROCS)

    def test_trace_lineage(self):
        self.assertEqual(corr.trace_process_lineage(4, self.PROCS), [4, 2, 1])

    def test_trace_lineage_root(self):
        self.assertEqual(corr.trace_process_lineage(1, self.PROCS), [1])

    def test_trace_lineage_mapping_input(self):
        self.assertEqual(corr.trace_process_lineage(5, {1: None, 3: 1, 5: 3}), [5, 3, 1])

    def test_trace_lineage_unknown_raises(self):
        with self.assertRaises(ValidationError):
            corr.trace_process_lineage(99, self.PROCS)


class TestClustering(unittest.TestCase):
    def test_cluster_events_by_host_day(self):
        events = [
            _event("e1", host="h1", timestamp="2026-12-06T10:00:00Z"),
            _event("e2", host="h1", timestamp="2026-12-06T11:00:00Z"),
            _event("e3", host="h1", timestamp="2026-12-07T10:00:00Z"),
            _event("e4", host="h2", timestamp="2026-12-06T10:00:00Z"),
        ]
        groups = corr.cluster_events_by_host_day(events)
        self.assertEqual(len(groups), 3)
        first = groups[0]
        self.assertEqual((first["host"], first["day"], first["count"]),
                         ("h1", "2026-12-06", 2))

    def test_cluster_events_missing_host_raises(self):
        with self.assertRaises(ValidationError):
            corr.cluster_events_by_host_day([_event("e1")])

    def test_cluster_alerts_by_entity(self):
        alerts = [
            _event("a1", entity="ana", severity="high"),
            _event("a2", entity="ana", severity="low"),
            _event("a3", entity="h1", severity="medium"),
        ]
        groups = corr.cluster_alerts_by_entity(alerts)
        ana = next(g for g in groups if g["entity"] == "ana")
        self.assertEqual(ana["count"], 2)
        self.assertEqual(ana["severities"], ["high", "low"])

    def test_cluster_alerts_custom_field(self):
        alerts = [_event("a1", host="h1"), _event("a2", host="h1")]
        groups = corr.cluster_alerts_by_entity(alerts, entity_field="host")
        self.assertEqual(groups[0]["count"], 2)

    def test_shared_infrastructure(self):
        events = [
            _event("e1", host="h1", dst_ip="10.0.0.9"),
            _event("e2", host="h2", dst_ip="10.0.0.9"),
            _event("e3", host="h1", dst_ip="10.0.0.8"),
        ]
        shared = corr.find_shared_infrastructure(events)
        self.assertEqual(len(shared), 1)
        self.assertEqual(shared[0]["value"], "10.0.0.9")
        self.assertEqual(shared[0]["hosts"], ["h1", "h2"])

    def test_shared_infrastructure_single_use_ignored(self):
        events = [_event("e1", dst_ip="10.0.0.1"), _event("e2", dst_ip="10.0.0.2")]
        self.assertEqual(corr.find_shared_infrastructure(events), [])

    def test_correlate_incidents_by_indicator(self):
        incidents = [
            _event("i1", indicators=["a.example", "10.0.0.1"]),
            _event("i2", indicators=["a.example", "b.example"]),
            _event("i3", indicators=["c.example"]),
        ]
        links = corr.correlate_incidents_by_indicator(incidents)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["shared_indicators"], ["a.example"])

    def test_entity_relationship_graph(self):
        entities = [
            {"id": "ana", "kind": "user", "label": "Ana"},
            {"id": "h1", "kind": "host", "label": "host1"},
        ]
        rels = [{"source": "ana", "target": "h1", "relation": "logged_in"}]
        graph = corr.build_entity_relationship_graph(entities, rels)
        self.assertEqual(graph["node_count"], 2)
        self.assertEqual(graph["edge_count"], 1)

    def test_entity_graph_unknown_endpoint_raises(self):
        with self.assertRaises(ValidationError):
            corr.build_entity_relationship_graph(
                [{"id": "ana", "kind": "user"}],
                [{"source": "ana", "target": "fantasma", "relation": "x"}])


class TestCorrelationStrengthAndCausality(unittest.TestCase):
    def test_score_full_match(self):
        a = _event("a", host="h1", user="ana", session_id="s1",
                   timestamp=1000, indicators=["x"])
        b = _event("b", host="h1", user="ana", session_id="s1",
                   timestamp=1000, indicators=["x"])
        result = corr.score_event_correlation_strength(a, b)
        self.assertEqual(result["score"], 1.0)
        self.assertIn("same_session", result["factors"])

    def test_score_no_match(self):
        a = _event("a", host="h1", user="ana", timestamp=1000)
        b = _event("b", host="h2", user="bia", timestamp=99999)
        result = corr.score_event_correlation_strength(a, b)
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["factors"], [])

    def test_score_time_decay(self):
        a = _event("a", host="h1", timestamp=1000)
        near = _event("b", host="h1", timestamp=1010)
        far = _event("c", host="h1", timestamp=1290)
        self.assertGreater(
            corr.score_event_correlation_strength(a, near)["score"],
            corr.score_event_correlation_strength(a, far)["score"])

    def test_score_missing_timestamp_raises(self):
        with self.assertRaises(ValidationError):
            corr.score_event_correlation_strength({"id": "a"}, {"id": "b"})

    def test_causal_predecessors(self):
        target = _event("t", host="h1", user="ana", timestamp=2000)
        events = [
            _event("e1", host="h1", user="ana", timestamp=1900),
            _event("e2", host="h2", user="ana", timestamp=1950),
            _event("e3", host="h9", user="zoe", timestamp=1900),
            _event("e4", host="h1", timestamp=2500),
        ]
        found = corr.find_causal_predecessors(target, events)
        self.assertEqual([f["event_id"] for f in found], ["e2", "e1"])
        self.assertIn("same_user", found[0]["reasons"])

    def test_downstream_effects(self):
        target = _event("t", host="h1", timestamp=1000)
        events = [
            _event("e1", host="h1", timestamp=1100),
            _event("e2", host="h1", timestamp=900),
            _event("e3", host="h2", timestamp=1200),
        ]
        found = corr.find_downstream_effects(target, events)
        self.assertEqual([f["event_id"] for f in found], ["e1"])

    def test_causal_target_not_mapping_raises(self):
        with self.assertRaises(ValidationError):
            corr.find_causal_predecessors("alvo", [])


class TestCampaignsAlertsDedup(unittest.TestCase):
    def test_multi_host_campaign(self):
        events = [
            _event(f"e{i}", host=f"h{i}", type="mimikatz", timestamp=1000 + i)
            for i in range(1, 4)
        ] + [_event("e9", host="h1", type="outro", timestamp=1000)]
        campaigns = corr.detect_multi_host_campaign(events)
        self.assertEqual(len(campaigns), 1)
        self.assertEqual(campaigns[0]["pattern"], "mimikatz")
        self.assertEqual(campaigns[0]["host_count"], 3)

    def test_multi_host_campaign_below_threshold(self):
        events = [_event("e1", host="h1", type="x"), _event("e2", host="h2", type="x")]
        self.assertEqual(corr.detect_multi_host_campaign(events, min_hosts=3), [])

    def test_group_events_by_campaign(self):
        events = [
            _event("e1", type="scan", timestamp=1000),
            _event("e2", type="scan", timestamp=1100),
            _event("e3", type="scan", timestamp=9000),
            _event("e4", type="scan", timestamp=9100),
        ]
        groups = corr.group_events_by_campaign(events, window_seconds=3600)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[1]["campaign_id"], "scan-2")

    def test_link_alert_to_hunt_session(self):
        link = corr.link_alert_to_hunt_session(
            {"id": "a1", "title": "Beacon suspeito"},
            {"id": "s9", "name": "Caça de dezembro"})
        self.assertEqual(link["alert_id"], "a1")
        self.assertEqual(link["session_id"], "s9")
        self.assertTrue(link["linked"])

    def test_link_alert_missing_id_raises(self):
        with self.assertRaises(ValidationError):
            corr.link_alert_to_hunt_session({"title": "sem id"}, {"id": "s1"})

    def test_merge_overlapping_alerts(self):
        alerts = [
            _event("a1", entity="h1", timestamp=1000, severity="high"),
            _event("a2", entity="h1", timestamp=1200, severity="low"),
            _event("a3", entity="h1", timestamp=9000, severity="high"),
            _event("a4", entity="h2", timestamp=1100, severity="high"),
        ]
        groups = corr.merge_overlapping_alerts(alerts, window_seconds=3600)
        self.assertEqual(len(groups), 3)
        first = next(g for g in groups if g["entity"] == "h1" and g["count"] == 2)
        self.assertEqual(first["alert_ids"], ["a1", "a2"])

    def test_merge_alerts_missing_entity_raises(self):
        with self.assertRaises(ValidationError):
            corr.merge_overlapping_alerts([_event("a1", timestamp=1000)])

    def test_deduplicate_findings(self):
        findings = [
            {"type": "beacon", "value": "evil.example"},
            {"type": "beacon", "value": "evil.example"},
            {"type": "beacon", "value": "other.example"},
        ]
        unique = corr.deduplicate_correlated_findings(findings)
        self.assertEqual(len(unique), 2)
        self.assertEqual(unique[0]["value"], "evil.example")

    def test_deduplicate_preserves_order(self):
        findings = [{"type": "a", "value": "1"}, {"type": "b", "value": "2"},
                    {"type": "a", "value": "1"}]
        self.assertEqual(
            [f["value"] for f in corr.deduplicate_correlated_findings(findings)],
            ["1", "2"])


# ---------------------------------------------------------------------------
# hunt_hypothesis
# ---------------------------------------------------------------------------

def _hypothesis(**fields):
    base = {
        "id": "hyp-1",
        "title": "Caça teste",
        "actor": "Ator X",
        "technique": "T1071",
        "tactic": "command_and_control",
        "expected_data": ["dns", "proxy"],
        "falsification_criterion": "nenhum beacon em 7 dias",
        "status": "draft",
        "evidence": [],
        "outcome": None,
    }
    base.update(fields)
    return base


class TestDraftAndTestability(unittest.TestCase):
    def test_draft_hypothesis(self):
        hyp = hypo.draft_hunt_hypothesis(
            actor="Ator X", technique="T1071",
            expected_data=["dns", "proxy"],
            falsification_criterion="nenhum beacon em 7 dias",
            tactic="command_and_control")
        self.assertEqual(hyp["status"], "draft")
        self.assertTrue(hyp["id"].startswith("hyp-"))
        self.assertEqual(hyp["title"], "Ator X usa T1071")

    def test_draft_deterministic_id(self):
        kwargs = dict(actor="A", technique="T1", expected_data=["dns"],
                      falsification_criterion="nada")
        self.assertEqual(
            hypo.draft_hunt_hypothesis(**kwargs)["id"],
            hypo.draft_hunt_hypothesis(**kwargs)["id"])

    def test_draft_missing_actor_raises(self):
        with self.assertRaises(ValidationError):
            hypo.draft_hunt_hypothesis(
                actor="", technique="T1071", expected_data=["dns"],
                falsification_criterion="x")

    def test_draft_empty_expected_data_raises(self):
        with self.assertRaises(ValidationError):
            hypo.draft_hunt_hypothesis(
                actor="A", technique="T1", expected_data=[],
                falsification_criterion="x")

    def test_score_fully_testable(self):
        result = hypo.score_hypothesis_testability(_hypothesis(), ["dns", "proxy", "edr"])
        self.assertEqual(result["score"], 100.0)
        self.assertTrue(result["testable"])

    def test_score_partial(self):
        result = hypo.score_hypothesis_testability(_hypothesis(), ["dns"])
        self.assertEqual(result["score"], 50.0)
        self.assertEqual(result["missing"], ["proxy"])
        self.assertFalse(result["testable"])

    def test_score_no_sources_declared(self):
        hyp = _hypothesis(expected_data=[])
        result = hypo.score_hypothesis_testability(hyp, ["dns"])
        self.assertEqual(result["score"], 0.0)
        self.assertFalse(result["testable"])

    def test_link_to_technique(self):
        catalog = [
            {"id": "T1071", "name": "Application Layer Protocol",
             "tactic": "command_and_control"},
            {"id": "T1059", "name": "Command and Scripting Interpreter",
             "tactic": "execution"},
        ]
        linked = hypo.link_hypothesis_to_technique(_hypothesis(), catalog)
        self.assertEqual(linked["techniques"][0]["name"], "Application Layer Protocol")
        self.assertEqual(linked["tactics"], ["command_and_control"])

    def test_link_unknown_technique_raises(self):
        with self.assertRaises(ValidationError):
            hypo.link_hypothesis_to_technique(_hypothesis(), [{"id": "T9999", "name": "X"}])

    def test_derive_questions(self):
        questions = hypo.derive_hunt_questions(_hypothesis())
        self.assertEqual(len(questions), 3)
        self.assertIn("dns", questions[0])
        self.assertIn("proxy", questions[1])

    def test_derive_questions_no_sources_raises(self):
        with self.assertRaises(ValidationError):
            hypo.derive_hunt_questions(_hypothesis(expected_data=[]))

    def test_rank_by_coverage(self):
        hyps = [
            _hypothesis(id="h1", expected_data=["dns"]),
            _hypothesis(id="h2", expected_data=["dns", "proxy"], risk=90),
            _hypothesis(id="h3", expected_data=["edr"], risk=10),
        ]
        ranked = hypo.rank_hypotheses_by_coverage(hyps, ["dns", "proxy"])
        self.assertEqual([r["hypothesis"]["id"] for r in ranked], ["h2", "h1", "h3"])
        self.assertEqual(ranked[0]["rank"], 1)

    def test_rank_bad_risk_raises(self):
        with self.assertRaises(ValidationError):
            hypo.rank_hypotheses_by_coverage(
                [_hypothesis(risk=150)], ["dns"])


class TestEvidenceRefutationOutcome(unittest.TestCase):
    def test_attach_evidence(self):
        hyp = hypo.attach_hypothesis_evidence(
            _hypothesis(),
            [{"id": "ev1", "description": "beacon às 03h"}])
        self.assertEqual(len(hyp["evidence"]), 1)
        self.assertTrue(hyp["evidence"][0]["supports"])

    def test_attach_refuting_evidence(self):
        hyp = hypo.attach_hypothesis_evidence(
            _hypothesis(), [{"id": "ev1"}], supports=False)
        self.assertFalse(hyp["evidence"][0]["supports"])

    def test_attach_evidence_missing_id_raises(self):
        with self.assertRaises(ValidationError):
            hypo.attach_hypothesis_evidence(_hypothesis(), [{"description": "x"}])

    def test_refute_with_absence(self):
        hyp = hypo.refute_hypothesis_with_absence(
            _hypothesis(), expected_data="beacon DNS",
            searched_sources=["dns", "proxy"])
        self.assertEqual(hyp["status"], "refuted")
        self.assertEqual(hyp["refutation"]["method"], "absence")
        self.assertIn("dns", hyp["refutation"]["searched_sources"])

    def test_refute_empty_sources_raises(self):
        with self.assertRaises(ValidationError):
            hypo.refute_hypothesis_with_absence(
                _hypothesis(), expected_data="x", searched_sources=[])

    def test_split_into_queries(self):
        queries = hypo.split_hypothesis_into_queries(_hypothesis())
        self.assertEqual(len(queries), 2)
        self.assertEqual(queries[0]["source"], "dns")
        self.assertEqual(queries[0]["hypothesis_id"], "hyp-1")

    def test_merge_duplicates(self):
        hyps = [
            _hypothesis(id="a", evidence=[{"id": "e1"}]),
            _hypothesis(id="b", evidence=[{"id": "e2"}]),
            _hypothesis(id="c", technique="T1059"),
        ]
        merged = hypo.merge_duplicate_hypotheses(hyps)
        self.assertEqual(len(merged), 2)
        self.assertEqual(len(merged[0]["evidence"]), 2)
        self.assertEqual(merged[0]["id"], "a")

    def test_expire_stale(self):
        hyps = [
            _hypothesis(id="old", last_tested="2026-01-01T00:00:00Z"),
            _hypothesis(id="new", last_tested="2026-12-01T00:00:00Z"),
            _hypothesis(id="no-stamp"),
        ]
        out = hypo.expire_stale_hypotheses(
            hyps, max_age_days=30, reference="2026-12-06T00:00:00Z")
        by_id = {h["id"]: h for h in out}
        self.assertTrue(by_id["old"]["expired"])
        self.assertEqual(by_id["old"]["status"], "expired")
        self.assertFalse(by_id["new"]["expired"])
        self.assertFalse(by_id["no-stamp"]["expired"])

    def test_expire_bad_max_age_raises(self):
        with self.assertRaises(ValidationError):
            hypo.expire_stale_hypotheses([], max_age_days=0)

    def test_tag_outcome(self):
        hyp = hypo.tag_hypothesis_outcome(_hypothesis(), "confirmed")
        self.assertEqual(hyp["outcome"], "confirmed")
        self.assertEqual(hyp["status"], "confirmed")

    def test_tag_invalid_outcome_raises(self):
        with self.assertRaises(ValidationError):
            hypo.tag_hypothesis_outcome(_hypothesis(), "talvez")

    def test_record_falsification(self):
        hyp = hypo.record_hypothesis_falsification(
            _hypothesis(), refuting_evidence=[{"id": "ev9"}],
            note="logs completos, nada encontrado")
        self.assertEqual(hyp["status"], "refuted")
        self.assertEqual(hyp["falsification"]["refuting_evidence"][0]["id"], "ev9")

    def test_record_falsification_empty_raises(self):
        with self.assertRaises(ValidationError):
            hypo.record_hypothesis_falsification(_hypothesis(), refuting_evidence=[])


class TestHypothesisPlanning(unittest.TestCase):
    def test_estimate_effort(self):
        result = hypo.estimate_hypothesis_effort(_hypothesis())
        self.assertEqual(result["estimated_hours"], 3.0)  # 2 fontes + 2 itens * 0.5
        self.assertEqual(result["level"], "medio")

    def test_estimate_effort_with_volume(self):
        result = hypo.estimate_hypothesis_effort(
            _hypothesis(), volume_per_source=1_000_000)
        self.assertGreater(result["estimated_hours"], 3.0)
        self.assertEqual(result["volume_factor_hours"], 6.0)

    def test_estimate_effort_bad_volume_raises(self):
        with self.assertRaises(ValidationError):
            hypo.estimate_hypothesis_effort(_hypothesis(), volume_per_source=-5)

    def test_map_to_log_sources(self):
        inventory = [
            {"name": "dns", "techniques": ["T1071", "T1071.004"]},
            {"name": "edr", "techniques": ["T1059"]},
        ]
        result = hypo.map_hypothesis_to_log_sources(_hypothesis(), inventory)
        self.assertEqual(result["sources"], ["dns"])
        self.assertFalse(result["uncovered"])

    def test_map_to_log_sources_uncovered(self):
        result = hypo.map_hypothesis_to_log_sources(
            _hypothesis(), [{"name": "edr", "techniques": ["T1059"]}])
        self.assertTrue(result["uncovered"])

    def test_clone_for_variant(self):
        clone = hypo.clone_hypothesis_for_variant(
            _hypothesis(), technique="T1071.004")
        self.assertNotEqual(clone["id"], "hyp-1")
        self.assertEqual(clone["variant_of"], "hyp-1")
        self.assertEqual(clone["technique"], "T1071.004")
        self.assertEqual(clone["status"], "draft")
        self.assertEqual(clone["evidence"], [])

    def test_clone_empty_technique_raises(self):
        with self.assertRaises(ValidationError):
            hypo.clone_hypothesis_for_variant(_hypothesis(), technique=" ")

    def test_review_bias(self):
        hyps = [
            _hypothesis(id="h1", technique="T1071", tactic="command_and_control"),
            _hypothesis(id="h2", technique="T1071", tactic="command_and_control"),
            _hypothesis(id="h3", technique="T1071", tactic="command_and_control",
                        falsification_criterion=""),
        ]
        findings = hypo.review_hypothesis_bias(hyps)
        self.assertIn("foco repetido numa só técnica", findings[0]["biases"])
        self.assertIn("sem critério de refutação", findings[2]["biases"])

    def test_review_bias_empty(self):
        self.assertEqual(hypo.review_hypothesis_bias([]), [])

    def test_chain_by_stage(self):
        hyps = [
            _hypothesis(id="h1", stage="actions_on_objectives"),
            _hypothesis(id="h2", stage="reconnaissance"),
            _hypothesis(id="h3", stage="desconhecido"),
        ]
        chain = hypo.chain_hypotheses_by_stage(hyps)
        self.assertEqual([c["stage"] for c in chain],
                         ["reconnaissance", "actions_on_objectives", "other"])

    def test_suggest_from_anomaly_known(self):
        hyp = hypo.suggest_hypothesis_from_anomaly(
            {"type": "dns_beaconing", "value": "evil.example"})
        self.assertIn("T1071.004", hyp["technique"])
        self.assertEqual(hyp["tactic"], "command_and_control")

    def test_suggest_from_anomaly_unknown(self):
        hyp = hypo.suggest_hypothesis_from_anomaly({"type": "coisa_estranha"})
        self.assertEqual(hyp["technique"], "Técnica a determinar")

    def test_suggest_from_anomaly_not_mapping_raises(self):
        with self.assertRaises(ValidationError):
            hypo.suggest_hypothesis_from_anomaly("beacon")

    def test_validate_scope_ok(self):
        result = hypo.validate_hypothesis_scope(
            _hypothesis(), available_sources=["dns", "proxy"])
        self.assertTrue(result["valid"])
        self.assertEqual(result["issues"], [])

    def test_validate_scope_missing_source(self):
        result = hypo.validate_hypothesis_scope(
            _hypothesis(), available_sources=["dns"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["missing_sources"], ["proxy"])

    def test_validate_scope_too_many_sources(self):
        result = hypo.validate_hypothesis_scope(
            _hypothesis(), available_sources=["dns", "proxy"], max_sources=1)
        self.assertFalse(result["valid"])

    def test_validate_scope_long_window(self):
        hyp = _hypothesis(time_window_days=90)
        result = hypo.validate_hypothesis_scope(
            hyp, available_sources=["dns", "proxy"])
        self.assertFalse(result["valid"])

    def test_export_json(self):
        text = hypo.export_hypothesis_register([_hypothesis()], fmt="json")
        rows = json.loads(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "draft")

    def test_export_markdown(self):
        text = hypo.export_hypothesis_register([_hypothesis()], fmt="markdown")
        self.assertIn("| id | título |", text)
        self.assertIn("hyp-1", text)

    def test_export_bad_fmt_raises(self):
        with self.assertRaises(ValidationError):
            hypo.export_hypothesis_register([], fmt="xml")


# ---------------------------------------------------------------------------
# sigma_validator_cand_g1
# ---------------------------------------------------------------------------

SIGMA_RULE = {
    "title": "Execução suspeita de PowerShell",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"Image|endswith": "\\powershell.exe",
                      "CommandLine|contains": "-enc"},
        "selection2": {"Image|endswith": "\\pwsh.exe"},
        "condition": "selection or selection2",
    },
    "level": "high",
    "status": "test",
    "description": "Detecta PowerShell com comando codificado",
    "author": "SOC",
}

SIGMA_YAML = """title: Teste YAML
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\powershell.exe'
    condition: selection
level: medium
description: Regra em YAML
author: SOC
"""

YARA_RULE = """rule Suspect_Downloader
{
    meta:
        description = "Detecta downloader suspeito em amostra"
        author = "SOC"
        date = "2026-12-01"
        reference = "https://example.invalid/caso-1"
    strings:
        $a = "download" nocase
        $b = { 4D 5A ?? 00 }
        $c = "http://evil.example/payload"
    condition:
        any of them
}
"""


class TestSigmaValidation(unittest.TestCase):
    def test_valid_rule(self):
        result = sigma.validate_sigma_rule_syntax(SIGMA_RULE)
        self.assertTrue(result["valid"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["title"], "Execução suspeita de PowerShell")
        self.assertEqual(result["level"], "high")

    def test_missing_title(self):
        rule = dict(SIGMA_RULE)
        del rule["title"]
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertFalse(result["valid"])
        self.assertIn("missing or empty 'title'", result["errors"])

    def test_missing_logsource(self):
        rule = dict(SIGMA_RULE)
        del rule["logsource"]
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertFalse(result["valid"])

    def test_logsource_without_fields(self):
        rule = dict(SIGMA_RULE)
        rule["logsource"] = {"other": "x"}
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertFalse(result["valid"])

    def test_invalid_level(self):
        rule = dict(SIGMA_RULE)
        rule["level"] = "extremo"
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertFalse(result["valid"])

    def test_condition_unknown_selection(self):
        rule = {
            "title": "T", "logsource": {"product": "windows"},
            "detection": {"selection": {"Image": "x"}, "condition": "fantasma"},
        }
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertFalse(result["valid"])

    def test_missing_description_is_warning(self):
        rule = dict(SIGMA_RULE)
        del rule["description"]
        result = sigma.validate_sigma_rule_syntax(rule)
        self.assertTrue(result["valid"])
        self.assertIn("missing 'description'", result["warnings"])

    def test_yaml_string_rule(self):
        result = sigma.validate_sigma_rule_syntax(SIGMA_YAML)
        self.assertTrue(result["valid"])
        self.assertEqual(result["title"], "Teste YAML")

    def test_rule_wrong_type_raises(self):
        with self.assertRaises(ValidationError):
            sigma.validate_sigma_rule_syntax(42)

    def test_yaml_invalid_raises(self):
        with self.assertRaises(ValidationError):
            sigma.validate_sigma_rule_syntax("linha sem dois pontos\noutra linha")


class TestSigmaOffline(unittest.TestCase):
    EVENTS = [
        {"Image": "C:\\Windows\\powershell.exe", "CommandLine": "powershell -enc AAAA"},
        {"Image": "C:\\Windows\\pwsh.exe", "CommandLine": "pwsh"},
        {"Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad"},
    ]

    def test_match_both_selections(self):
        result = sigma.test_sigma_rule_offline(SIGMA_RULE, self.EVENTS)
        self.assertEqual(result["matched_indexes"], [0, 1])
        self.assertEqual(result["match_count"], 2)
        self.assertEqual(result["total"], 3)

    def test_and_condition(self):
        rule = {
            "title": "T", "logsource": {"product": "windows"},
            "detection": {
                "selection": {"Image|endswith": "powershell.exe"},
                "filter": {"CommandLine|contains": "seguro"},
                "condition": "selection and not filter",
            },
        }
        events = [
            {"Image": "powershell.exe", "CommandLine": "rodar seguro"},
            {"Image": "powershell.exe", "CommandLine": "rodar x"},
        ]
        result = sigma.test_sigma_rule_offline(rule, events)
        self.assertEqual(result["matched_indexes"], [1])

    def test_one_of_wildcard(self):
        rule = {
            "title": "T", "logsource": {"product": "linux"},
            "detection": {
                "selection_a": {"Image": "a"},
                "selection_b": {"Image": "b"},
                "condition": "1 of selection*",
            },
        }
        result = sigma.test_sigma_rule_offline(
            rule, [{"Image": "b"}, {"Image": "c"}])
        self.assertEqual(result["matched_indexes"], [0])

    def test_invalid_rule_raises(self):
        with self.assertRaises(ValidationError):
            sigma.test_sigma_rule_offline({"title": "incompleta"}, [])

    def test_events_wrong_type_raises(self):
        with self.assertRaises(ValidationError):
            sigma.test_sigma_rule_offline(SIGMA_RULE, "não é lista")

    def test_unsupported_modifier_raises(self):
        rule = {
            "title": "T", "logsource": {"product": "windows"},
            "detection": {
                "selection": {"Image|regex": ".*"},
                "condition": "selection",
            },
        }
        with self.assertRaises(ValidationError):
            sigma.test_sigma_rule_offline(rule, [{"Image": "x"}])


class TestYara(unittest.TestCase):
    def test_lint_valid(self):
        result = sigma.lint_yara_rule_metadata(YARA_RULE)
        self.assertTrue(result["valid"])
        self.assertEqual(result["name"], "Suspect_Downloader")
        self.assertEqual(result["string_count"], 3)

    def test_lint_missing_description(self):
        rule = YARA_RULE.replace(
            '        description = "Detecta downloader suspeito em amostra"\n', "")
        result = sigma.lint_yara_rule_metadata(rule)
        self.assertFalse(result["valid"])
        self.assertIn("missing meta field: description", result["errors"])

    def test_lint_bad_date(self):
        rule = YARA_RULE.replace('2026-12-01', '01/12/2026')
        result = sigma.lint_yara_rule_metadata(rule)
        self.assertFalse(result["valid"])

    def test_lint_no_strings(self):
        rule = """rule Vazia
{
    meta:
        description = "Regra sem strings aqui"
        author = "SOC"
        date = "2026-12-01"
    condition:
        true
}
"""
        result = sigma.lint_yara_rule_metadata(rule)
        self.assertFalse(result["valid"])

    def test_lint_not_a_rule_raises(self):
        with self.assertRaises(ValidationError):
            sigma.lint_yara_rule_metadata("isto não é uma regra yara")

    def test_yara_match_text_nocase(self):
        result = sigma.test_yara_rule_on_samples(
            YARA_RULE, [b"faz DOWNLOAD de arquivo", b"nada aqui"])
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["results"][0]["matched_strings"], ["$a"])

    def test_yara_match_hex_wildcard(self):
        rule = """rule HexRule
{
    meta:
        description = "Regra hexadecimal de teste"
        author = "SOC"
        date = "2026-12-01"
    strings:
        $h = { 4D 5A ?? 00 }
    condition:
        $h
}
"""
        result = sigma.test_yara_rule_on_samples(
            rule, [{"name": "mz", "data": b"\x4d\x5a\x90\x00\xff"}])
        self.assertTrue(result["results"][0]["matched"])

    def test_yara_no_match(self):
        result = sigma.test_yara_rule_on_samples(YARA_RULE, [b"arquivo limpo"])
        self.assertEqual(result["match_count"], 0)

    def test_yara_all_of_them(self):
        rule = YARA_RULE.replace("any of them", "all of them")
        result = sigma.test_yara_rule_on_samples(
            rule, [b"download http://evil.example/payload \x4d\x5a\x90\x00"])
        self.assertTrue(result["results"][0]["matched"])

    def test_yara_invalid_rule_raises(self):
        with self.assertRaises(ValidationError):
            sigma.test_yara_rule_on_samples("rule {", [b"x"])

    def test_yara_bad_sample_raises(self):
        with self.assertRaises(ValidationError):
            sigma.test_yara_rule_on_samples(YARA_RULE, [{"name": "s", "data": "texto"}])


# ---------------------------------------------------------------------------
# custody_cand_g1
# ---------------------------------------------------------------------------

SHA_A = "a" * 64
SHA_B = "b" * 64


class TestChainOfCustody(unittest.TestCase):
    def test_record_genesis(self):
        entry = custody.record_chain_of_custody(
            "ev-1", custodian="Ana", action="coleta",
            location="host1", timestamp="2026-12-06T10:00:00Z")
        self.assertIsNone(entry["previous_hash"])
        self.assertEqual(len(entry["entry_hash"]), 64)
        self.assertEqual(entry["timestamp"], "2026-12-06T10:00:00+00:00")

    def test_record_chain_links(self):
        first = custody.record_chain_of_custody(
            "ev-1", custodian="Ana", action="coleta",
            timestamp="2026-12-06T10:00:00Z")
        second = custody.record_chain_of_custody(
            "ev-1", custodian="Beto", action="transferência",
            timestamp="2026-12-06T11:00:00Z",
            previous_hash=first["entry_hash"])
        self.assertEqual(second["previous_hash"], first["entry_hash"])
        self.assertNotEqual(second["entry_hash"], first["entry_hash"])

    def test_record_hash_deterministic(self):
        kwargs = dict(custodian="Ana", action="coleta",
                      timestamp="2026-12-06T10:00:00Z")
        a = custody.record_chain_of_custody("ev-1", **kwargs)
        b = custody.record_chain_of_custody("ev-1", **kwargs)
        self.assertEqual(a["entry_hash"], b["entry_hash"])

    def test_record_empty_custodian_raises(self):
        with self.assertRaises(ValidationError):
            custody.record_chain_of_custody("ev-1", custodian=" ", action="coleta")

    def test_record_bad_previous_hash_raises(self):
        with self.assertRaises(ValidationError):
            custody.record_chain_of_custody(
                "ev-1", custodian="Ana", action="coleta", previous_hash="xyz")

    def test_record_bad_timestamp_raises(self):
        with self.assertRaises(ValidationError):
            custody.record_chain_of_custody(
                "ev-1", custodian="Ana", action="coleta", timestamp="ontem")


class TestEvidenceManifest(unittest.TestCase):
    def test_manifest(self):
        manifest = custody.generate_evidence_manifest(
            [
                {"evidence_id": "ev-2", "sha256": SHA_B, "location": "cofre B"},
                {"evidence_id": "ev-1", "sha256": SHA_A, "location": "cofre A",
                 "custodian": "Ana", "size_bytes": 1024},
            ],
            generated_at="2026-12-06T12:00:00Z")
        self.assertEqual(manifest["evidence_count"], 2)
        self.assertEqual([i["evidence_id"] for i in manifest["items"]], ["ev-1", "ev-2"])
        self.assertEqual(len(manifest["manifest_hash"]), 64)

    def test_manifest_hash_deterministic(self):
        evidences = [{"evidence_id": "ev-1", "sha256": SHA_A}]
        a = custody.generate_evidence_manifest(evidences)
        b = custody.generate_evidence_manifest(evidences)
        self.assertEqual(a["manifest_hash"], b["manifest_hash"])

    def test_manifest_empty(self):
        manifest = custody.generate_evidence_manifest([])
        self.assertEqual(manifest["evidence_count"], 0)

    def test_manifest_duplicate_id_raises(self):
        with self.assertRaises(ValidationError):
            custody.generate_evidence_manifest([
                {"evidence_id": "ev-1", "sha256": SHA_A},
                {"evidence_id": "ev-1", "sha256": SHA_B},
            ])

    def test_manifest_bad_sha_raises(self):
        with self.assertRaises(ValidationError):
            custody.generate_evidence_manifest([
                {"evidence_id": "ev-1", "sha256": "não é hash"},
            ])

    def test_manifest_negative_size_raises(self):
        with self.assertRaises(ValidationError):
            custody.generate_evidence_manifest([
                {"evidence_id": "ev-1", "sha256": SHA_A, "size_bytes": -1},
            ])

    def test_manifest_wrong_type_raises(self):
        with self.assertRaises(ValidationError):
            custody.generate_evidence_manifest("não é lista")


if __name__ == "__main__":
    unittest.main()
