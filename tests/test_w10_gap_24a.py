"""Regression guard for the W3-24A gap closure (catalogue G-1151..G-1167).

This suite does not reimplement any feature. It checks that the wave-3 merge
still exposes the documented implementation, documentation and tests for every
ID, and that the offline/non-goal contract survives future merges. The guards
are deliberately static where possible so a dropped function, doc row or test
is caught immediately.

Only the three modules of this block are inspected; no other test module is
imported or executed here.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from garbage_intel import runtime_reliability as rr
from garbage_intel import schema_audit as sa

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "benchmark.py"

_SPEC = importlib.util.spec_from_file_location("benchmark_gap24a", TOOL)
benchmark = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = benchmark  # dataclasses resolves annotations via sys.modules
_SPEC.loader.exec_module(benchmark)

# Per-ID implementation symbols. Dotted paths are resolved from one of the
# three modules below; the IDs that predate this module are deliberately left
# where they were published (no duplication).
MODULES = {"bench": benchmark, "rr": rr, "sa": sa}
IMPLEMENTATION = {
    "G-1151": ("bench.parse_sizes", "bench.build_report", "bench.render_json", "bench.render_csv", "bench.main"),
    "G-1152": ("bench._measure", "bench.build_report"),
    "G-1153": ("rr.WorkBudget", "rr.WorkBudget.request", "rr.WorkBudget.cancel", "rr.BudgetExceeded", "rr.JobCancelled"),
    "G-1154": ("rr.JobQueue", "rr.JobQueue.enqueue", "rr.JobQueue.claim", "rr.JobQueue.heartbeat", "rr.JobQueue.complete", "rr.JobQueue.fail"),
    "G-1155": ("rr.CheckpointStore", "rr.CheckpointStore.save", "rr.CheckpointStore.load", "rr.checkpointed_lines"),
    "G-1156": ("rr.JobQueue.pause", "rr.JobQueue.resume", "rr.JobPreempted"),
    "G-1157": ("rr.LANES", "rr.LANE_PRIORITIES", "rr.JobQueue.enqueue"),
    "G-1158": ("rr.Backpressure", "rr.Backpressure.admit", "rr.Backpressure.release", "rr.Backpressure.observe"),
    "G-1159": ("rr.STAGES", "rr.run_pipeline"),
    "G-1160": ("rr.MetricsRegistry", "rr.MetricsRegistry.record_stage", "rr.MetricsRegistry.increment", "rr.MetricsRegistry.snapshot"),
    "G-1161": ("rr.diagnostic_report", "rr._assert_metrics_only"),
    "G-1162": ("rr.FdSample", "rr.FdLeakDetector", "rr.FdLeakError"),
    "G-1163": ("rr.stress_read",),
    "G-1164": ("rr.corrupt_copy", "rr.sqlite_integrity", "rr.zip_integrity", "rr.package_integrity"),
    "G-1165": ("rr.JobQueue.simulate_crash", "rr.JobQueue.recover", "rr.JobQueue.requeue_interrupted"),
    "G-1166": ("sa.check_idempotent_migrations", "sa._snapshot", "sa._differences"),
    "G-1167": ("sa.audit_schema", "sa.API_MODELS"),
}
ALL_IDS = tuple(IMPLEMENTATION)

# Explicit ID -> test method map: the original tests predate the test_gNNNN
# naming convention, so renaming them would break other suites.
TEST_FILES = {
    **{ident: "tests/test_benchmark_tool.py" for ident in ALL_IDS[:2]},
    **{ident: "tests/test_w3_24a.py" for ident in ALL_IDS[2:15]},
    **{ident: "tests/test_schema_audit.py" for ident in ALL_IDS[15:]},
}
TEST_METHODS = {
    "G-1151": ("test_parse_sizes_deduplicates_and_keeps_order", "test_prints_json_report"),
    "G-1152": ("test_measure_produces_samples_without_leaving_tracing_on", "test_report_schema_without_native_builds"),
    "G-1153": ("test_budget_counts_units_before_work", "test_cancellation_is_observed_before_and_after_accounting"),
    "G-1154": ("test_enqueue_claim_complete_survives_queue_recreation", "test_expired_lease_is_recovered_once_and_can_be_requeued"),
    "G-1155": ("test_store_roundtrip_and_atomic_replace", "test_lines_resume_from_byte_offset_without_duplicates"),
    "G-1156": ("test_pause_is_cooperative_and_refuses_external_resources",),
    "G-1157": ("test_interactive_jobs_preempt_batch_jobs",),
    "G-1158": ("test_high_and_low_watermarks_prevent_flapping",),
    "G-1159": ("test_pipeline_records_all_four_stages",),
    "G-1160": ("test_metrics_reject_free_text_keys_and_values",),
    "G-1161": ("test_diagnostic_report_has_no_case_content",),
    "G-1162": ("test_detector_sees_a_deliberately_open_file",),
    "G-1163": ("test_cancellation_mid_read_returns_partial_progress",),
    "G-1164": ("test_sqlite_probe_detects_truncated_and_zeroed_copies",),
    "G-1165": ("test_simulated_crash_during_import_resumes_from_checkpoint",),
    "G-1166": ("test_fresh_database_is_not_created_at_source_path", "test_repeated_trigger_redefinition_is_detected"),
    "G-1167": ("test_initialized_database_matches_expected_schema_and_api_models", "test_legacy_database_reports_missing_structures_and_api_fields"),
}

SOURCE_FILES = {
    "bench": ROOT / "tools" / "benchmark.py",
    "rr": ROOT / "garbage_intel" / "runtime_reliability.py",
    "sa": ROOT / "garbage_intel" / "schema_audit.py",
}

# Constants are part of the contract too, but are not callable.
NON_CALLABLE = frozenset({"rr.LANES", "rr.LANE_PRIORITIES", "rr.STAGES", "sa.API_MODELS"})


def _methods(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _imports(path: Path) -> set[tuple[str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    result: set[tuple[str, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update((alias.name.split(".")[0], 0) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.add((node.module.split(".")[0] if node.module else "", node.level))
    return result


def _calls(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        names.add(function.id if isinstance(function, ast.Name) else getattr(function, "attr", ""))
    return names


def _resolve(dotted: str):
    prefix, *attributes = dotted.split(".")
    value = MODULES[prefix]
    for attribute in attributes:
        value = getattr(value, attribute)
    return value


def _blocked_network():
    return (
        mock.patch("socket.socket", side_effect=AssertionError("network")),
        mock.patch("socket.create_connection", side_effect=AssertionError("network")),
        mock.patch("socket.getaddrinfo", side_effect=AssertionError("network")),
        mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")),
        mock.patch("urllib.request.urlretrieve", side_effect=AssertionError("network")),
    )


class CoverageMatrixTests(unittest.TestCase):
    """Every ID keeps a doc row, a callable implementation and a test."""

    def test_all_seventeen_ids_are_documented(self):
        w3_doc = (ROOT / "docs" / "W3_24A.md").read_text(encoding="utf-8")
        benchmark_doc = (ROOT / "docs" / "BENCHMARK_TOOL.md").read_text(encoding="utf-8")
        schema_doc = (ROOT / "docs" / "SCHEMA_AUDIT.md").read_text(encoding="utf-8")
        for ident in ALL_IDS:
            with self.subTest(id=ident):
                self.assertIn(f"| {ident} |", w3_doc)
        self.assertIn("G-1151", benchmark_doc)
        self.assertIn("G-1152", benchmark_doc)
        self.assertIn("G-1166", schema_doc)
        self.assertIn("G-1167", schema_doc)

    def test_all_ids_have_callable_implementation(self):
        for ident, symbols in IMPLEMENTATION.items():
            for symbol in symbols:
                with self.subTest(id=ident, symbol=symbol):
                    value = _resolve(symbol)
                    self.assertIsNotNone(value)
                    if symbol not in NON_CALLABLE:
                        self.assertTrue(callable(value))

    def test_all_ids_have_a_test(self):
        methods = {path: _methods(ROOT / path) for path in set(TEST_FILES.values())}
        for ident, expected in TEST_METHODS.items():
            available = methods[TEST_FILES[ident]]
            for name in expected:
                with self.subTest(id=ident, method=name):
                    self.assertIn(name, available)

    def test_blocks_are_not_duplicated(self):
        rr_source = SOURCE_FILES["rr"].read_text(encoding="utf-8")
        sa_source = SOURCE_FILES["sa"].read_text(encoding="utf-8")
        bench_source = SOURCE_FILES["bench"].read_text(encoding="utf-8")
        for ident in ALL_IDS[:2]:
            for symbol in IMPLEMENTATION[ident]:
                name = symbol.split(".")[-1]
                self.assertNotIn(f"def {name}(", rr_source)
                self.assertNotIn(f"def {name}(", sa_source)
        for ident in ALL_IDS[2:15]:
            for symbol in IMPLEMENTATION[ident]:
                name = symbol.split(".")[-1]
                self.assertNotIn(f"def {name}(", bench_source)
                self.assertNotIn(f"def {name}(", sa_source)
        for ident in ALL_IDS[15:]:
            for symbol in IMPLEMENTATION[ident]:
                name = symbol.split(".")[-1]
                self.assertNotIn(f"def {name}(", rr_source)
                self.assertNotIn(f"def {name}(", bench_source)

    def test_benchmark_doc_attributes_non_goals_to_the_right_ids(self):
        text = (ROOT / "docs" / "BENCHMARK_TOOL.md").read_text(encoding="utf-8")
        non_goals = text.split("## Non-goals", 1)[1]
        self.assertIn("No CI performance gate", non_goals)
        self.assertIn("G-1151/G-1152", non_goals)
        self.assertNotIn("G-1153", non_goals)
        self.assertIn("peak", text.lower())


class OfflineContractTests(unittest.TestCase):
    """No network, no execution: enforced statically and behaviourally."""

    ALLOWED_IMPORTS = {
        "__future__", "argparse", "collections", "contextlib", "csv", "dataclasses",
        "gc", "hashlib", "io", "json", "math", "os", "pathlib", "random", "re",
        "sqlite3", "statistics", "sys", "tempfile", "threading", "time", "tracemalloc",
        "typing", "uuid", "zipfile", "garbage_intel", "native", "fuzzy_hash", "db",
    }
    FORBIDDEN_CALLS = {
        "urlopen", "urlretrieve", "create_connection", "socket", "getaddrinfo",
        "gethostbyname", "system", "popen", "Popen", "check_output", "eval",
        "exec", "__import__", "kill", "killpg", "pthread_kill",
    }

    def test_only_local_and_stdlib_imports_are_used(self):
        for key, path in SOURCE_FILES.items():
            for name, level in _imports(path):
                with self.subTest(module=key, imported=name):
                    self.assertIn(level, (0, 1))
                    if name == "" and level == 1:
                        continue  # "from . import db": relative import inside the package
                    self.assertIn(name, self.ALLOWED_IMPORTS)

    def test_no_network_execution_or_process_kill_calls_in_source(self):
        for key, path in SOURCE_FILES.items():
            for name in _calls(path):
                with self.subTest(module=key, call=name):
                    self.assertNotIn(name, self.FORBIDDEN_CALLS)

    def test_public_functions_run_with_network_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lines = root / "lines.jsonl"
            lines.write_text("a\nb\nc\n", encoding="utf-8")
            database = root / "case.sqlite3"
            connection = sqlite3.connect(database)
            try:
                connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
                connection.commit()
            finally:
                connection.close()
            package = root / "package.zip"
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("note.txt", "synthetic")
            queue = rr.JobQueue(root / "jobs.sqlite3")
            job = queue.enqueue("parse", {"n": 1})
            claimed = queue.claim("worker-1")
            queue.checkpoint(job["id"], "worker-1", {"offset": 1})
            patched = _blocked_network()
            for patch in patched:
                patch.start()
            try:
                json.dumps(benchmark.build_report(["entropy"], [16], 1, 4096, 1151))
                json.dumps(benchmark.render_csv(benchmark.build_report(["entropy"], [16], 1, 4096, 1151)))
                json.dumps(list(rr.checkpointed_lines(lines, every=1)))
                json.dumps(rr.diagnostic_report(queue, rr.MetricsRegistry()))
                json.dumps(rr.stress_read(lines, chunk_bytes=2))
                json.dumps(rr.sqlite_integrity(database))
                json.dumps(rr.zip_integrity(package))
                json.dumps(str(rr.corrupt_copy(package, root / "copy.zip", mode="flip")))
                json.dumps(sa.audit_schema(database))
                json.dumps(sa.check_idempotent_migrations(database))
                json.dumps(sa.wal_report(database))
                queue.complete(claimed["id"], "worker-1")
            finally:
                for patch in reversed(patched):
                    patch.stop()

    def test_runtime_queue_is_opt_in_and_has_no_application_db_import(self):
        source = SOURCE_FILES["rr"].read_text(encoding="utf-8")
        self.assertNotIn("from . import db", source)
        self.assertNotIn("from garbage_intel import db", source)
        for path in (ROOT / "garbage_intel").glob("*.py"):
            if path.name == "runtime_reliability.py":
                continue
            self.assertNotIn("runtime_reliability", path.read_text(encoding="utf-8"), path.name)


class NonGoalsTests(unittest.TestCase):
    """Documented limits and boundaries stay intact after future merges."""

    def test_documented_limits_match_the_code(self):
        self.assertEqual(benchmark.HARD_MAX_INPUT_BYTES, 4 * 1024 * 1024)
        self.assertEqual(benchmark.MAX_DATASETS, 16)
        self.assertEqual(benchmark.MAX_REPEAT, 10)
        self.assertEqual(benchmark.MAX_TOTAL_BYTES, 4 * 1024 * 1024)
        self.assertEqual(rr.MAX_PAYLOAD_BYTES, 64 * 1024)
        self.assertEqual(rr.MAX_CHECKPOINT_BYTES, 16 * 1024)
        self.assertEqual(rr.MAX_CORRUPT_BYTES, 16 * 1024 * 1024)
        self.assertEqual(rr.MAX_JOBS, 10_000)
        self.assertEqual(rr.STAGES, ("read", "parse", "index", "render"))
        self.assertEqual(rr.LANES, ("interactive", "batch"))

    def test_budget_is_cooperative_and_state_only(self):
        budget = rr.WorkBudget(max_units=2)
        budget.cancel()
        self.assertTrue(budget.cancelled)
        self.assertEqual(budget.snapshot()["cancelled"], True)
        with self.assertRaises(rr.JobCancelled):
            budget.request()
        with self.assertRaises(rr.BudgetExceeded):
            rr.WorkBudget(max_units=1).request(2)

    def test_checkpoints_are_bounded_and_never_leave_the_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            store = rr.CheckpointStore(Path(directory) / "checkpoints")
            with self.assertRaises(rr.ReliabilityError):
                store.save("../escape", {"offset": 1})
            with self.assertRaises(rr.ReliabilityError):
                store.save("job", {"blob": "x" * (rr.MAX_CHECKPOINT_BYTES + 1)})
            self.assertEqual(list(store.directory.iterdir()), [])

    def test_external_resource_is_a_caller_declaration_not_a_handle_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = rr.JobQueue(Path(directory) / "queue.sqlite3")
            job = queue.enqueue("fetch", {}, external_resource=True)
            queue.claim("w")
            with self.assertRaises(rr.JobStateError):
                queue.pause(job["id"])
            self.assertEqual(queue.get(job["id"])["state"], "running")

    def test_diagnostic_guard_rejects_nested_case_content(self):
        for value in (
            {"totals": {"note": "synthetic case content"}},
            {"parsers": [{"label": "alice"}]},
            {"queue": {"payload": {"secret": "value"}}},
            {"value": object()},
        ):
            with self.subTest(value=value), self.assertRaises(rr.ReliabilityError):
                rr._assert_metrics_only(value)

    def test_fd_report_is_counts_only(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.txt"
            source.write_text("synthetic", encoding="utf-8")
            with rr.FdLeakDetector() as detector:
                with source.open("rb") as handle:
                    handle.read()
            self.assertEqual(
                set(detector.last_report),
                {"before", "after", "delta", "tolerance", "method", "leaked"},
            )
            self.assertNotIn("target", detector.last_report)

    def test_flip_corruption_is_deterministic_bounded_and_detection_still_works(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            healthy = root / "healthy.sqlite3"
            connection = sqlite3.connect(healthy)
            try:
                connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT)")
                connection.execute("INSERT INTO t (note) VALUES ('synthetic')")
                connection.commit()
            finally:
                connection.close()
            first = rr.corrupt_copy(healthy, root / "one.sqlite3", mode="flip")
            second = rr.corrupt_copy(healthy, root / "two.sqlite3", mode="flip")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertNotEqual(first.read_bytes(), healthy.read_bytes())
            # A handful of bit flips need not land on a page that SQLite
            # checks; the reliable negative case stays covered by zero_header.
            zeroed = rr.corrupt_copy(healthy, root / "zeroed.sqlite3", mode="zero_header")
            self.assertFalse(rr.sqlite_integrity(zeroed)["ok"])
            self.assertTrue(rr.sqlite_integrity(healthy)["ok"])
            oversized = root / "oversized.bin"
            with oversized.open("wb") as handle:
                handle.truncate(rr.MAX_CORRUPT_BYTES + 1)
            with self.assertRaises(rr.ReliabilityError):
                rr.corrupt_copy(oversized, root / "out.bin")

    def test_schema_audit_targets_are_never_written(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "case.sqlite3"
            connection = sqlite3.connect(database)
            try:
                connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
                connection.commit()
            finally:
                connection.close()
            before = database.read_bytes()
            sa.audit_schema(database)
            sa.check_idempotent_migrations(database)
            self.assertEqual(database.read_bytes(), before)
            self.assertIn("mode=ro", SOURCE_FILES["sa"].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
