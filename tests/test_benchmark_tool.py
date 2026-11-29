"""Tests for tools/benchmark.py (G-1151/G-1152)."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "benchmark.py"

_SPEC = importlib.util.spec_from_file_location("benchmark_tool", TOOL)
benchmark = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = benchmark  # dataclasses resolves annotations via sys.modules
_SPEC.loader.exec_module(benchmark)

from garbage_intel import native  # noqa: E402
from garbage_intel.modules import fuzzy_hash  # noqa: E402
from garbage_intel.modules.file_intel import _entropy as production_entropy  # noqa: E402


def small_report(parsers=None, sizes=(32,), repeat=1, max_input_bytes=4096, seed=1151):
    """Build a report with native engines forced off, so results are stable."""
    with mock.patch.dict(
        benchmark.TARGETS,
        {
            name: replace(target, native=lambda payload: None)
            for name, target in benchmark.TARGETS.items()
        },
    ):
        return benchmark.build_report(
            list(parsers or sorted(benchmark.TARGETS)),
            list(sizes),
            repeat,
            max_input_bytes,
            seed,
        )


class ConfigTests(unittest.TestCase):
    def test_parse_sizes_deduplicates_and_keeps_order(self):
        self.assertEqual(benchmark.parse_sizes("64, 32, 64", 1024), [64, 32])

    def test_parse_sizes_rejects_bad_values(self):
        for text, cap in (
            ("", 1024),
            ("abc", 1024),
            ("0", 1024),
            ("-4", 1024),
            ("1.5", 1024),
            ("32,", 1024),
            ("2048", 1024),
            ("1.5.0", benchmark.HARD_MAX_INPUT_BYTES),
        ):
            with self.subTest(text=text, cap=cap), self.assertRaises(benchmark.ConfigError):
                benchmark.parse_sizes(text, cap)

    def test_parse_sizes_enforces_count_and_total_ceiling(self):
        sizes = ",".join(str(index + 1) for index in range(benchmark.MAX_DATASETS + 1))
        with self.assertRaises(benchmark.ConfigError):
            benchmark.parse_sizes(sizes, benchmark.HARD_MAX_INPUT_BYTES)
        with self.assertRaises(benchmark.ConfigError):
            benchmark.parse_sizes(
                f"{benchmark.MAX_TOTAL_BYTES},1", benchmark.HARD_MAX_INPUT_BYTES
            )

    def test_hard_ceiling_cannot_be_raised_by_the_flag(self):
        with self.assertRaises(benchmark.ConfigError):
            benchmark._validate_max_input_bytes(benchmark.HARD_MAX_INPUT_BYTES + 1)
        with self.assertRaises(benchmark.ConfigError):
            benchmark._validate_max_input_bytes(0)
        with self.assertRaises(benchmark.ConfigError):
            benchmark._validate_max_input_bytes(True)

    def test_repeat_and_seed_bounds(self):
        self.assertEqual(benchmark._validate_repeat(1), 1)
        self.assertEqual(benchmark._validate_seed(0), 0)
        for value in (0, -1, benchmark.MAX_REPEAT + 1, True):
            with self.subTest(value=value), self.assertRaises(benchmark.ConfigError):
                benchmark._validate_repeat(value)
        for value in (-1, 2**31, True):
            with self.subTest(value=value), self.assertRaises(benchmark.ConfigError):
                benchmark._validate_seed(value)

    def test_unknown_parser_is_refused(self):
        with self.assertRaises(benchmark.ConfigError) as caught:
            benchmark.build_report(["missing"], [32], 1, 4096, 1151)
        self.assertIn("missing", str(caught.exception))


class DatasetTests(unittest.TestCase):
    def test_bytes_dataset_is_deterministic_synthetic_and_bounded(self):
        first = benchmark._build_bytes_dataset(512, 1151)
        second = benchmark._build_bytes_dataset(512, 1151)
        self.assertEqual(first.payload, second.payload)
        self.assertNotEqual(first.payload, benchmark._build_bytes_dataset(512, 1152).payload)
        self.assertEqual(len(first.payload), 512)
        self.assertEqual(first.size_bytes, 512)
        self.assertEqual(first.items, 1)
        self.assertTrue(set(first.payload).issubset(set(benchmark.SAFE_ALPHABET)))

    def test_domain_dataset_uses_only_synthetic_domains(self):
        dataset = benchmark._build_domain_dataset(4096, 1151)
        target, candidates = dataset.payload
        self.assertEqual(target, "synthetic-1151.example")
        self.assertLessEqual(len(candidates), 600)
        self.assertEqual(dataset.items, len(candidates))
        self.assertEqual(dataset.size_bytes, sum(len(v) for v in (target, *candidates)))
        for value in (target, *candidates):
            self.assertTrue(value.endswith(".example"))
            self.assertTrue(
                all(character.isalnum() or character in "-." for character in value)
            )
        self.assertEqual(dataset.payload, benchmark._build_domain_dataset(4096, 1151).payload)

    def test_requested_size_drives_item_count_without_exceeding_it(self):
        small = benchmark._build_domain_dataset(24, 1151)
        large = benchmark._build_domain_dataset(2400, 1151)
        self.assertEqual(small.items, 1)
        self.assertEqual(large.items, 100)
        self.assertLessEqual(large.size_bytes, benchmark.MAX_TOTAL_BYTES)


class EngineTests(unittest.TestCase):
    def test_measure_produces_samples_without_leaving_tracing_on(self):
        def work(payload):
            return sum(payload)

        payload = tuple(range(64))
        run = benchmark._measure(work, payload, 2)
        self.assertEqual(len(run["samples"]), 2)
        self.assertEqual(run["_result"], sum(payload))
        self.assertLessEqual(run["min_seconds"], run["median_seconds"])
        self.assertLessEqual(run["median_seconds"], run["max_seconds"])
        self.assertGreaterEqual(run["peak_bytes"], 0)
        self.assertFalse(tracemalloc.is_tracing())

    def test_entropy_fallback_matches_production_fallback(self):
        payload = benchmark._build_bytes_dataset(256, 1151).payload
        self.assertEqual(benchmark._python_entropy(payload), production_entropy(payload))

    def test_fuzzy_fallback_matches_public_helpers(self):
        payload = benchmark._build_bytes_dataset(256, 1151).payload
        result = benchmark._python_fuzzy(payload)
        self.assertEqual(result["tlsh"], fuzzy_hash.python_tlsh(payload))
        self.assertEqual(result["ssdeep"], fuzzy_hash.python_ssdeep(payload))

    def test_domain_fallback_matches_production_fallback(self):
        payload = benchmark._build_domain_dataset(128, 1151).payload
        self.assertEqual(benchmark._python_domain(payload), benchmark.TARGETS["domain-similarity"].fallback(payload))
        target, candidates = payload
        self.assertEqual(
            benchmark._python_domain(payload)[0],
            native.python_domain_distance(target, candidates[0], 2),
        )

    def test_parity_helpers(self):
        self.assertTrue(benchmark._entropy_parity(1.001, 1.0))
        self.assertFalse(benchmark._entropy_parity(1.1, 1.0))
        self.assertTrue(
            benchmark._fuzzy_parity({"tlsh": None, "ssdeep": "3:x"}, {"tlsh": "T1", "ssdeep": "3:x"})
        )
        self.assertFalse(
            benchmark._fuzzy_parity({"tlsh": "T1", "ssdeep": "3:x"}, {"tlsh": "T1", "ssdeep": "3:y"})
        )
        self.assertTrue(benchmark._domain_parity((1, 2), (1, 2)))
        self.assertFalse(benchmark._domain_parity((1, 2), None))


class ReportTests(unittest.TestCase):
    def test_report_schema_without_native_builds(self):
        report = small_report()
        self.assertEqual(report["tool"], "benchmark")
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["seed"], 1151)
        self.assertEqual(report["repeat"], 1)
        self.assertEqual(report["limits"]["hard_max_input_bytes"], benchmark.HARD_MAX_INPUT_BYTES)
        self.assertEqual(len(report["results"]), len(benchmark.TARGETS))
        for entry in report["results"]:
            self.assertIn("native_engines", report)
            self.assertNotIn("native", entry["engines"])
            self.assertIsNone(entry["comparison"])
            self.assertEqual(entry["note"], "native-engine-unavailable")
            fallback = entry["engines"]["fallback"]
            self.assertEqual(fallback["engine"], "python-fallback")
            self.assertEqual(len(fallback["samples"]), 1)
            self.assertGreater(fallback["peak_bytes"], 0)
            self.assertGreaterEqual(fallback["median_seconds"], 0)
        json.dumps(report)  # nothing internal (such as _result) leaks into output

    def test_report_compares_available_native_engine(self):
        entropy = benchmark.TARGETS["entropy"]
        with mock.patch.dict(
            benchmark.TARGETS,
            {"entropy": replace(entropy, native=benchmark._python_entropy)},
        ):
            report = benchmark.build_report(["entropy"], [32], 1, 4096, 1151)
        entry = report["results"][0]
        self.assertEqual(entry["engines"]["native"]["engine"], "c-native")
        self.assertEqual(entry["engines"]["fallback"]["engine"], "python-fallback")
        self.assertTrue(entry["comparison"]["parity"])
        self.assertIsInstance(entry["comparison"]["speedup"], float)
        self.assertIsInstance(entry["comparison"]["peak_ratio"], float)
        self.assertNotIn("note", entry)

    def test_csv_has_two_rows_per_result_and_comparison_on_native_row(self):
        report = small_report(parsers=["entropy"], sizes=(32,))
        rows = list(self._csv_rows(benchmark.render_csv(report)))
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["engine"] for row in rows], ["c-native", "python-fallback"])
        self.assertEqual([row["available"] for row in rows], ["False", "True"])
        self.assertEqual(rows[0]["parity"], "")
        self.assertEqual(rows[0]["median_seconds"], "")
        self.assertEqual(rows[1]["samples"], "1")
        self.assertEqual(rows[1]["note"], "native-engine-unavailable")

    @staticmethod
    def _csv_rows(text):
        import csv
        import io

        return csv.DictReader(io.StringIO(text))


class CliTests(unittest.TestCase):
    def _run(self, *arguments):
        return subprocess.run(
            [sys.executable, str(TOOL), *arguments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_lists_parsers(self):
        result = self._run("--list-parsers")
        self.assertEqual(result.returncode, 0, result.stderr)
        names = [item["name"] for item in json.loads(result.stdout)]
        self.assertEqual(names, sorted(benchmark.TARGETS))

    def test_prints_json_report(self):
        result = self._run("--parser", "entropy", "--sizes", "32", "--repeat", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(len(report["results"]), 1)
        self.assertEqual(report["results"][0]["parser"], "entropy")

    def test_writes_csv_report_to_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.csv"
            result = self._run(
                "--parser", "entropy", "--sizes", "32", "--repeat", "1",
                "--format", "csv", "--output", str(output),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            rows = list(ReportTests._csv_rows(output.read_text(encoding="utf-8")))
            self.assertEqual([row["parser"] for row in rows], ["entropy", "entropy"])

    def test_refuses_oversized_request_before_generating_it(self):
        result = self._run("--sizes", "999999")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("exceeds --max-input-bytes", result.stderr)

    def test_refuses_invalid_repeat_and_unknown_parser(self):
        repeat = self._run("--repeat", "0")
        self.assertEqual(repeat.returncode, 2)
        self.assertIn("--repeat", repeat.stderr)
        parser = self._run("--parser", "missing")
        self.assertEqual(parser.returncode, 2)

    def test_no_input_file_argument_and_no_sample_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            suspicious = Path(directory) / "sample.bin"
            suspicious.write_bytes(b"MARKER-DO-NOT-READ")
            result = self._run("--sizes", "32", "--parser", "entropy", str(suspicious))
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("MARKER", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
