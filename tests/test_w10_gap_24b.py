"""Regression guard for the W3-24B gap closure (G-1168 .. G-1184).

This suite does not reimplement any feature. It checks that wave-3 still
exposes the documented implementation, documentation and tests for every ID of
the block, and that the offline/non-goal contract survives future merges. It
also pins the two defects closed in this pass: the external-volume read could
follow a symlink out of the analyst-selected folder (G-1177), and a long
acyclic ``$ref`` chain raised ``RecursionError`` instead of respecting
``max_depth`` (G-1184).

Only this block's module and the three modules that already carry the five
skipped ideas are inspected; no other test module is imported or executed.
Every payload is synthetic and lives in a temporary directory.
"""

from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import parser_cache as pc
from garbage_intel import parser_limits as pl
from garbage_intel import resilience_checks as rc
from garbage_intel import schema_audit as sa

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "garbage_intel" / "resilience_checks.py"

MODULES = {"rc": rc, "sa": sa, "pc": pc, "pl": pl}

# Implementation symbols per ID. The five ideas published by other modules
# stay there: they are checked, never duplicated in resilience_checks.py.
IMPLEMENTATION = {
    "G-1168": (
        "rc.check_python_version",
        "rc.python_compatibility_report",
        "rc.syntax_compatibility",
        "rc.FEATURE_PROBES",
    ),
    "G-1169": ("rc.missing_dependency_report", "rc.OPTIONAL_ENGINES"),
    "G-1170": (
        "rc.normalize_architecture",
        "rc.host_architecture",
        "rc.architecture_support",
        "rc.platform_matrix",
        "rc.ARCHITECTURES",
    ),
    "G-1171": ("rc.benchmark_sqlite", "rc._median"),
    "G-1172": ("sa.wal_report",),
    "G-1173": ("rc.validate_backup", "rc.compact_after_backup"),
    "G-1174": ("rc.storage_footprint", "rc._directory_footprint"),
    "G-1175": (
        "rc.plan_evidence_move",
        "rc.verify_evidence_plan",
        "rc.execute_evidence_move",
    ),
    "G-1176": ("rc.ExternalVolume", "rc.VolumeSnapshot", "rc.external_volume_status"),
    "G-1177": ("rc.GuardedRead", "rc.read_preserving_state"),
    "G-1178": ("pc.ParserCache", "pc.CacheKey"),
    "G-1179": ("pc.ParserCache.invalidate",),
    # W8-02 (R02-N5) removed the subprocess runner: isolated_parse validates
    # and refuses on every path, so there is no runner source to inspect.
    "G-1180": ("rc.isolated_parse",),
    "G-1181": (
        "rc.PARSER_TIMEOUTS",
        "rc.timeout_for",
        "rc.Deadline",
        "rc.parser_deadline",
        "rc.timeout_policy_report",
    ),
    "G-1182": ("pl.Limits", "pl.check_depth", "pl.check_item"),
    "G-1183": ("pl.Budget", "pl.read_bounded"),
    "G-1184": (
        "rc.detect_reference_loops",
        "rc.detect_json_ref_loops",
        "rc.ReferenceLoopError",
    ),
}
ALL_IDS = tuple(IMPLEMENTATION)
NON_CALLABLE = frozenset(
    {
        "rc.FEATURE_PROBES",
        "rc.OPTIONAL_ENGINES",
        "rc.ARCHITECTURES",
        "rc.PARSER_TIMEOUTS",
        "rc._RUNNER_SOURCE",
    }
)

# The original tests predate the test_gNNNN convention; an explicit map keeps
# the traceability without renaming (and breaking) them.
TEST_FILES = {
    **{ident: "tests/test_w3_24b.py" for ident in ALL_IDS if ident not in
       {"G-1172", "G-1178", "G-1179", "G-1182", "G-1183"}},
    "G-1172": "tests/test_schema_audit.py",
    "G-1178": "tests/test_parser_cache.py",
    "G-1179": "tests/test_parser_cache.py",
    "G-1182": "tests/test_parser_limits.py",
    "G-1183": "tests/test_parser_limits.py",
}
TEST_METHODS = {
    "G-1168": (
        "test_version_window_is_pure_and_bounded",
        "test_required_stdlib_features_exist_on_host",
        "test_syntax_check_flags_newer_grammar",
    ),
    "G-1169": ("test_missing_optional_dependencies_keep_fallbacks",),
    "G-1170": (
        "test_architecture_aliases_and_host",
        "test_matrix_covers_platforms_architectures_and_absent_engines",
    ),
    "G-1171": (
        "test_small_benchmark_is_reproducible_and_bounded",
        "test_benchmark_rejects_excessive_requests",
    ),
    "G-1172": ("test_long_wal_session_reports_checkpoint_and_file_sizes",),
    "G-1173": (
        "test_stale_backup_is_refused_and_non_sqlite_is_invalid",
        "test_compaction_requires_valid_backup_and_can_replace",
    ),
    "G-1174": (
        "test_evidence_caches_and_indexes_are_counted_by_category",
        "test_truncation_and_missing_paths",
    ),
    "G-1175": (
        "test_plan_execute_and_verify",
        "test_stale_plan_and_unsafe_paths_are_rejected",
        "test_delete_source_requires_full_verification",
    ),
    "G-1176": ("test_connected_read_preserves_state", "test_missing_marker_and_unsafe_paths"),
    "G-1177": ("test_disconnect_keeps_partial_data_and_state", "test_missing_marker_and_unsafe_paths"),
    "G-1178": (
        "test_key_composes_bytes_version_and_canonical_options",
        "test_changing_any_factor_misses_without_global_purge",
    ),
    "G-1179": ("test_invalidate_only_removes_the_exact_variant",),
    # R02-N5 replaced the two former runner tests: the successful-boundary
    # case became the two refusal cases below, and the errors/network case was
    # renamed. All replacement tests keep asserting the same contract.
    "G-1180": (
        "test_execution_is_never_available",
        "test_execution_requires_explicit_approval",
        "test_errors_and_network_are_never_reached",
        "test_arguments_are_validated",
    ),
    "G-1181": ("test_family_policy_and_overrides", "test_deadline_is_monotonic_and_checkable"),
    "G-1182": ("test_depth_and_item_count_are_independent",),
    "G-1183": (
        "test_budget_is_cumulative_across_reads",
        "test_read_bounded_stops_a_single_oversized_stream",
    ),
    "G-1184": (
        "test_cycles_are_detected_and_interrupt_the_walk",
        "test_shared_references_are_not_false_positives",
        "test_limits_and_flat_inputs",
        "test_json_pointer_reference_cycles",
    ),
}
SKIPPED = {"G-1172", "G-1178", "G-1179", "G-1182", "G-1183"}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _methods(path: Path) -> set[str]:
    return {
        node.name
        for node in ast.walk(_tree(path))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _resolve(dotted: str):
    prefix, *attributes = dotted.split(".")
    value = MODULES[prefix]
    for attribute in attributes:
        value = getattr(value, attribute)
    return value


def _network_patches():
    return (
        mock.patch("socket.socket", side_effect=AssertionError("network")),
        mock.patch("socket.create_connection", side_effect=AssertionError("network")),
        mock.patch("socket.getaddrinfo", side_effect=AssertionError("network")),
        mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")),
    )


class CoverageMatrixTests(unittest.TestCase):
    """Every ID keeps a doc row, a callable implementation and a test."""

    def test_all_seventeen_ids_are_documented(self):
        doc = (ROOT / "docs" / "W3_24B.md").read_text(encoding="utf-8")
        for ident in ALL_IDS:
            with self.subTest(id=ident):
                self.assertIn(f"| {ident} |", doc)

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

    def test_skipped_ideas_are_not_duplicated(self):
        source = MODULE.read_text(encoding="utf-8")
        for ident in SKIPPED:
            for symbol in IMPLEMENTATION[ident]:
                name = symbol.split(".")[-1]
                with self.subTest(id=ident, symbol=name):
                    self.assertNotIn(f"def {name}(", source)

    def test_doc_records_both_gap_fixes(self):
        doc = (ROOT / "docs" / "W3_24B.md").read_text(encoding="utf-8")
        self.assertIn("iterativo", doc)
        self.assertIn("symlinks", doc)


class OfflineContractTests(unittest.TestCase):
    """No network and no code execution from the module itself."""

    ALLOWED_IMPORTS = {
        "__future__", "ast", "base64", "collections", "dataclasses", "datetime",
        "hashlib", "json", "os", "pathlib", "platform", "random", "resource",
        "shutil", "signal", "sqlite3", "subprocess", "sys", "tempfile",
        "threading", "time", "typing",
    }
    FORBIDDEN_CALLS = {
        "urlopen", "urlretrieve", "create_connection", "getaddrinfo",
        "gethostbyname", "system", "popen", "Popen", "check_output", "eval",
        "exec",
    }

    def test_imports_are_stdlib_only_and_offline(self):
        modules: set[str] = set()
        for node in ast.walk(_tree(MODULE)):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.add(node.module.split(".")[0] if node.module else "")
        self.assertTrue(modules <= self.ALLOWED_IMPORTS, modules - self.ALLOWED_IMPORTS)
        for forbidden in ("socket", "urllib", "http", "requests", "ftplib", "smtplib"):
            self.assertNotIn(forbidden, modules)

    def test_no_forbidden_calls_in_module_body(self):
        calls: set[str] = set()
        for node in ast.walk(_tree(MODULE)):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            if isinstance(function, ast.Name):
                calls.add(function.id)
            elif isinstance(function, ast.Attribute):
                # platform.system() is an offline host probe, not os.system().
                receiver = function.value.id if isinstance(function.value, ast.Name) else ""
                if receiver != "platform":
                    calls.add(function.attr)
        self.assertFalse(calls & self.FORBIDDEN_CALLS, calls & self.FORBIDDEN_CALLS)

    def test_pure_controls_run_with_network_blocked(self):
        probes = (
            lambda: rc.check_python_version((3, 10, 0)),
            lambda: rc.normalize_architecture("arm64"),
            lambda: rc.missing_dependency_report("Linux", ["garbage_c"]),
            lambda: rc.platform_matrix(systems=["Linux"], architectures=["x86_64"]),
            lambda: rc.timeout_policy_report(),
            lambda: rc.parser_deadline("text"),
            lambda: rc.detect_reference_loops({"a": [1, 2]}),
            lambda: rc.detect_json_ref_loops({"a": {"value": 1}}),
            lambda: rc.benchmark_sqlite((2,), repeat=1),
        )
        patches = _network_patches()
        for patch in patches:
            patch.start()
        try:
            for probe in probes:
                self.assertIsNotNone(probe())
        finally:
            for patch in reversed(patches):
                patch.stop()

    def test_isolated_runner_never_starts_a_process(self):
        # The socket-blocking child runner is gone (W8-02); nothing is spawned.
        source = Path(rc.__file__).read_text(encoding="utf-8")
        self.assertNotIn("import subprocess", source)
        self.assertFalse(hasattr(rc, "_RUNNER_SOURCE"))


class NonGoalTests(unittest.TestCase):
    """Bounds, cooperative limits and opt-in side effects stay intact."""

    def test_declared_windows_and_family_policies(self):
        self.assertEqual(rc.MIN_PYTHON, (3, 10))
        self.assertEqual(rc.MAX_TESTED_PYTHON, (3, 14))
        self.assertEqual(set(rc.PARSER_TIMEOUTS), {
            "text", "archive", "office", "pdf", "image", "media", "forensic", "default"
        })
        self.assertEqual(rc.timeout_for("text"), 5.0)
        with self.assertRaises(ValueError):
            rc.timeout_for("text", overrides={"text": 0})

    def test_benchmark_and_volume_bounds_are_refused(self):
        with self.assertRaises(ValueError):
            rc.benchmark_sqlite(())
        with self.assertRaises(ValueError):
            rc.benchmark_sqlite((30_000,), repeat=1)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".garbage-volume").write_bytes(b"")
            (root / "case.bin").write_bytes(b"abc")
            volume = rc.ExternalVolume(root)
            with self.assertRaises(ValueError):
                rc.read_preserving_state(volume, "../escape")
            with self.assertRaises(ValueError):
                rc.read_preserving_state(volume, str(root / "case.bin"))
            with self.assertRaises(ValueError):
                rc.read_preserving_state(volume, "case.bin", chunk_size=0)

    def test_deadline_is_cooperative_and_backup_is_mandatory(self):
        deadline = rc.Deadline(1.0, now=10.0)
        with mock.patch.object(rc.time, "monotonic", return_value=11.5):
            with self.assertRaises(rc.TimeoutExpiredError):
                deadline.check("gap")
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "case.sqlite3"
            connection = sqlite3.connect(database)
            try:
                connection.execute("CREATE TABLE t (id INTEGER)")
                connection.commit()
            finally:
                connection.close()
            with self.assertRaises(rc.BackupValidationError):
                rc.compact_after_backup(database, Path(folder) / "absent.sqlite3")

    def test_loop_limits_are_enforced(self):
        with self.assertRaises(rc.LimitsError):
            rc.detect_reference_loops([1, 2, 3], max_items=2)
        document = {"definitions": {"a": {"$ref": "#/definitions/b"},
                                    "b": {"$ref": "#/definitions/a"}}}
        with self.assertRaises(rc.ReferenceLoopError):
            rc.detect_json_ref_loops(document)


class GapRegressionTests(unittest.TestCase):
    """The two defects found in this pass never return."""

    def test_g1177_symlink_cannot_read_outside_the_volume(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "volume"
            root.mkdir()
            (root / ".garbage-volume").write_bytes(b"")
            (root / "case.bin").write_bytes(b"inside")
            outside = Path(folder) / "personal.txt"
            outside.write_bytes(b"PRIVATE-DATA")
            (root / "leak.bin").symlink_to(outside)
            nested = root / "nested"
            nested.mkdir()
            (nested / "leak.bin").symlink_to(outside)

            volume = rc.ExternalVolume(root)
            for relative in ("leak.bin", "nested/leak.bin"):
                with self.subTest(relative=relative):
                    with self.assertRaises(ValueError):
                        rc.read_preserving_state(volume, relative)
            # Legitimate reads inside the selected folder still work.
            good = rc.read_preserving_state(volume, "case.bin")
            self.assertTrue(good.complete)
            self.assertEqual(good.data, b"inside")

    def test_g1184_long_acyclic_ref_chain_obeys_max_depth(self):
        definitions = {}
        for index in range(1200):
            definitions[f"n{index}"] = (
                {"$ref": f"#/definitions/n{index + 1}"}
                if index < 1199
                else {"value": 1199}
            )
        document = {"definitions": definitions}
        report = rc.detect_json_ref_loops(document, max_depth=4096)
        self.assertTrue(report["ok"])
        self.assertEqual(report["refs"], 1199)
        with self.assertRaises(rc.LimitsError):
            rc.detect_json_ref_loops(document, max_depth=100)


if __name__ == "__main__":
    unittest.main()
