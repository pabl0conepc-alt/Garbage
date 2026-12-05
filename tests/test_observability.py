"""Testes do módulo de observabilidade offline (logs e métricas)."""

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.observability import (
    compare_telemetry,
    correlate_telemetry,
    detect_telemetry_changes,
    export_telemetry,
    index_telemetry,
    inventory_telemetry,
    telemetry_report,
    validate_telemetry,
    verify_telemetry_integrity,
)

RECORDS = [
    {"timestamp": "2026-12-04T10:00:00Z", "source": "agent", "service": "api",
     "kind": "log", "severity": "info", "message": "started"},
    {"timestamp": "2026-12-04T10:00:05Z", "source": "agent", "service": "api",
     "kind": "metric", "metric": "cpu", "value": 0.5},
    {"timestamp": "2026-12-04T10:00:10Z", "source": "sensor", "service": "db",
     "kind": "log", "severity": "error", "message": "timeout"},
    {"timestamp": "2026-12-04T10:01:00Z", "source": "sensor", "service": "db",
     "kind": "metric", "metric": "latency", "value": 12.0},
]


class InventoryTests(unittest.TestCase):
    def test_counts_and_time_range_are_deterministic(self):
        result = inventory_telemetry(RECORDS)
        self.assertEqual(result["records"], 4)
        self.assertEqual(result["by_kind"], {"log": 2, "metric": 2})
        self.assertEqual(result["by_service"], {"api": 2, "db": 2})
        self.assertEqual(result["by_source"], {"agent": 2, "sensor": 2})
        self.assertEqual(result["by_severity"], {"error": 1, "info": 1})
        self.assertEqual(result["time_range"],
                         ["2026-12-04T10:00:00Z", "2026-12-04T10:01:00Z"])
        self.assertEqual(result, inventory_telemetry(RECORDS))
        self.assertEqual(inventory_telemetry([])["time_range"], None)


class ValidateTests(unittest.TestCase):
    def test_valid_records(self):
        result = validate_telemetry(RECORDS)
        self.assertTrue(result["valid"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["counts"], {"records": 4, "logs": 2, "metrics": 2})

    def test_reports_bad_records_without_raising(self):
        records = RECORDS + [
            {"timestamp": "not-a-time", "source": "x", "service": "y", "kind": "log"},
            {"timestamp": "2026-12-04T10:00:00Z", "source": "x", "service": "y",
             "kind": "metric", "metric": "m", "value": "high"},
            {"timestamp": "2026-12-04T10:00:00Z", "source": "x", "service": "y", "kind": "weird"},
        ]
        result = validate_telemetry(records)
        self.assertFalse(result["valid"])
        self.assertEqual(len(result["problems"]), 3)
        self.assertTrue(any("timestamp" in problem for problem in result["problems"]))
        self.assertTrue(any("value" in problem for problem in result["problems"]))
        self.assertTrue(any("kind" in problem for problem in result["problems"]))

    def test_rejects_wrong_container(self):
        for bad in (None, "text", {"timestamp": 1}):
            with self.assertRaises(ValidationError):
                validate_telemetry(bad)


class IntegrityTests(unittest.TestCase):
    def test_detects_duplicates_and_order_and_digest(self):
        clean = verify_telemetry_integrity(RECORDS)
        self.assertTrue(clean["valid"])
        self.assertEqual(clean["issues"], [])
        self.assertEqual(len(clean["digest"]), 64)
        messy = verify_telemetry_integrity([RECORDS[1], RECORDS[0], RECORDS[0]])
        self.assertFalse(messy["valid"])
        self.assertTrue(any("duplicate" in issue for issue in messy["issues"]))
        self.assertTrue(any("out of order" in issue for issue in messy["issues"]))
        self.assertEqual(clean["digest"], verify_telemetry_integrity(RECORDS)["digest"])


class IndexTests(unittest.TestCase):
    def test_indexes_are_sorted(self):
        result = index_telemetry([RECORDS[1], RECORDS[0], RECORDS[2]])
        self.assertEqual(result["ordered"], [1, 0, 2])
        self.assertEqual(result["by_service"], {"api": [0, 1], "db": [2]})
        self.assertEqual(result["by_severity"], {"error": [2], "info": [1]})


class CorrelateTests(unittest.TestCase):
    def test_pairs_metrics_with_logs_of_the_same_service(self):
        logs = [item for item in RECORDS if item["kind"] == "log"]
        metrics = [item for item in RECORDS if item["kind"] == "metric"]
        result = correlate_telemetry(logs, metrics, window_seconds=60)
        self.assertEqual(result["counts"], {"pairs": 2, "unpaired_metrics": 0, "unpaired_logs": 0})
        self.assertEqual([pair["metric"] for pair in result["pairs"]], ["cpu", "latency"])
        tight = correlate_telemetry(logs, metrics, window_seconds=1)
        self.assertEqual(tight["counts"]["pairs"], 0)
        self.assertEqual(tight["counts"]["unpaired_metrics"], 2)
        with self.assertRaises(ValidationError):
            correlate_telemetry(logs, metrics, window_seconds=0)


class ChangesTests(unittest.TestCase):
    def test_added_removed_changed(self):
        before = RECORDS
        after = [dict(RECORDS[0]), dict(RECORDS[1]), dict(RECORDS[2]), dict(RECORDS[3]),
                 {"timestamp": "2026-12-04T10:02:00Z", "source": "new", "service": "api",
                  "kind": "log", "severity": "warn", "message": "deploy"}]
        after[1]["value"] = 0.9
        result = detect_telemetry_changes(before, after)
        self.assertEqual(len(result["added"]), 1)
        self.assertEqual(result["removed"], [])
        self.assertEqual(len(result["changed"]), 1)
        self.assertEqual(result["changed"][0]["fields"], ["value"])
        self.assertEqual(detect_telemetry_changes(before, before),
                         {"added": [], "removed": [], "changed": [], "counts":
                          {"added": 0, "removed": 0, "changed": 0}})


class ReportTests(unittest.TestCase):
    def test_summary_lines_and_codes(self):
        result = telemetry_report(RECORDS)
        self.assertIn("4 record(s)", result["summary"])
        self.assertEqual(result["facts"]["kind"], {"log": 2, "metric": 2})
        self.assertIn("logs_present", result["reason_codes"])
        self.assertIn("metrics_present", result["reason_codes"])
        duplicate = telemetry_report(RECORDS + [RECORDS[0]])
        self.assertIn("duplicate_records", duplicate["reason_codes"])
        self.assertTrue(any(line.startswith("issue: ") for line in duplicate["lines"]))


class RobustnessTests(unittest.TestCase):
    def test_out_of_range_timestamps_raise_validation_error(self):
        for value in (1e300, 10**400, -1e300):
            with self.assertRaises(ValidationError):
                inventory_telemetry(
                    [{"timestamp": value, "source": "s", "service": "x", "kind": "log"}]
                )

    def test_naive_timestamps_are_utc(self):
        import os
        import time

        if not hasattr(time, "tzset"):
            self.skipTest("tzset unavailable on this platform")
        previous = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/New_York"
            time.tzset()
            base = {"source": "s", "service": "x", "kind": "log", "message": "m"}
            result = detect_telemetry_changes(
                [dict(base, timestamp="2026-01-01T00:00:00")],
                [dict(base, timestamp="2026-01-01T00:00:00Z")],
            )
            self.assertEqual(
                result["counts"], {"added": 0, "removed": 0, "changed": 0}
            )
        finally:
            if previous is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous
            time.tzset()

    def test_report_reports_invalid_samples_instead_of_raising(self):
        result = telemetry_report(
            [{"timestamp": "x", "source": "s", "service": "s", "kind": "log"}]
        )
        self.assertIn("invalid_records", result["reason_codes"])
        self.assertTrue(
            any(line.startswith("problem: ") for line in result["lines"])
        )


class CompareTelemetryTests(unittest.TestCase):
    def test_metric_deltas_and_regressions(self):
        right = [dict(RECORDS[0]), dict(RECORDS[1], value=2.0),
                 dict(RECORDS[2]), dict(RECORDS[3], value=4.0)]
        result = compare_telemetry(RECORDS, right)
        self.assertEqual(result["metrics"]["api:cpu"]["left_mean"], 0.5)
        self.assertEqual(result["metrics"]["api:cpu"]["right_mean"], 2.0)
        self.assertTrue(result["metrics"]["api:cpu"]["regression"])
        self.assertEqual(result["metrics"]["db:latency"]["delta"], -8.0)
        self.assertEqual(result["counts"]["regressions"], 1)
        self.assertIn("metric_regressions", result["reason_codes"])
        self.assertEqual(result, compare_telemetry(RECORDS, right))


class ExportTelemetryTests(unittest.TestCase):
    def test_formats(self):
        text = export_telemetry(RECORDS)
        self.assertEqual(len(json.loads(text)), 4)
        self.assertEqual(export_telemetry(RECORDS), text)
        lines = export_telemetry(RECORDS, fmt="jsonl").splitlines()
        self.assertEqual(len(lines), 4)
        csv_text = export_telemetry(RECORDS, fmt="csv")
        self.assertEqual(
            csv_text.splitlines()[0],
            "timestamp,source,service,kind,severity,message,metric,value",
        )
        self.assertEqual(len(csv_text.splitlines()), 5)
        self.assertIn("records: 4", export_telemetry(RECORDS, fmt="text"))
        with self.assertRaises(ValidationError):
            export_telemetry(RECORDS, fmt="xml")


class SurrogateTests(unittest.TestCase):
    """Lone surrogates must be rejected instead of breaking the digest."""

    def test_surrogate_field_raises_validation_error(self):
        records = json.loads(json.dumps(RECORDS))
        records[0]["message"] = "started\ud800"
        for function in (verify_telemetry_integrity, export_telemetry):
            with self.subTest(function=function.__name__):
                with self.assertRaises(ValidationError):
                    function(records)
        # The report deliberately keeps going: the record is listed as invalid.
        report = telemetry_report(records)
        self.assertIn("invalid_records", report["reason_codes"])


if __name__ == "__main__":
    unittest.main()
