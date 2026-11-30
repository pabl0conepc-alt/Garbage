"""W3-24B: reliability controls for catalog ideas G-1168 .. G-1184.

Only this module is run for the wave-3 worktree. Every fixture is synthetic,
kept in a temporary directory and contains no personal data. No network
connection or external process beyond the explicitly tested parser runner is
started.
"""

import os
import sqlite3
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import resilience_checks as rc


class PythonCompatibilityTests(unittest.TestCase):
    def test_version_window_is_pure_and_bounded(self):
        result = rc.check_python_version((3, 10, 0))
        self.assertTrue(result["at_least_minimum"])
        self.assertTrue(result["within_tested_window"])
        self.assertFalse(
            rc.check_python_version((3, 9, 9))["at_least_minimum"]
        )
        self.assertFalse(
            rc.check_python_version((3, 15, 0))["within_tested_window"]
        )
        with self.assertRaises(ValueError):
            rc.check_python_version((3, 10))

    def test_required_stdlib_features_exist_on_host(self):
        report = rc.python_compatibility_report()
        self.assertTrue(report["ok"])
        self.assertTrue(report["current"]["at_least_minimum"])
        self.assertTrue(report["syntax"]["compatible"])
        required = [item for item in report["features"] if item["required"]]
        self.assertTrue(required)
        self.assertTrue(all(item["available"] and item["ok"] for item in required))

    def test_syntax_check_flags_newer_grammar(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "new_syntax.py"
            source.write_text(
                "try:\n    pass\nexcept* ValueError:\n    pass\n", encoding="utf-8"
            )
            good = Path(folder) / "old_syntax.py"
            good.write_text("x = 1\n", encoding="utf-8")
            report = rc.syntax_compatibility(folder, minimum=(3, 10))
        self.assertEqual(report["checked_files"], 2)
        self.assertFalse(report["compatible"])
        self.assertEqual(len(report["incompatible"]), 1)
        self.assertEqual(Path(report["incompatible"][0]["path"]).name, "new_syntax.py")


class PlatformMatrixTests(unittest.TestCase):
    def test_architecture_aliases_and_host(self):
        for name in ("amd64", "x64", "x86-64"):
            self.assertEqual(rc.normalize_architecture(name), "x86_64")
        self.assertEqual(rc.normalize_architecture("arm64"), "aarch64")
        self.assertEqual(rc.normalize_architecture("mystery"), "unknown")
        self.assertIn(rc.host_architecture(), rc.ARCHITECTURES)
        self.assertTrue(rc.architecture_support("arm64")["runnable"])

    def test_missing_optional_dependencies_keep_fallbacks(self):
        report = rc.missing_dependency_report("Linux", ["garbage_c", "not-a-library"])
        self.assertEqual(report["missing"], ["garbage_c"])
        self.assertEqual(report["unknown_missing"], ["not-a-library"])
        self.assertTrue(report["core_available"])
        self.assertTrue(report["all_features_have_fallback"])
        entropy = next(
            item for item in report["features"] if item["feature"] == "entropy"
        )
        self.assertEqual(entropy["backend"], "python-fallback")
        with self.assertRaises(ValueError):
            rc.missing_dependency_report("Plan9")

    def test_matrix_covers_platforms_architectures_and_absent_engines(self):
        matrix = rc.platform_matrix(
            systems=["Linux", "Windows", "Darwin"],
            architectures=["x86_64", "aarch64", "i686"],
            missing=["garbage_rust"],
        )
        self.assertEqual(len(matrix["combinations"]), 9)
        self.assertTrue(matrix["all_runnable"])
        self.assertEqual(matrix["missing"], ["garbage_rust"])
        for row in matrix["combinations"]:
            self.assertIn("garbage_rust", row["python_fallbacks"])
            self.assertNotIn("garbage_rust", row["native_backends"])
        self.assertEqual(rc.architecture_support("unknown")["level"], "unknown")


class SqliteBenchmarkTests(unittest.TestCase):
    def test_small_benchmark_is_reproducible_and_bounded(self):
        first = rc.benchmark_sqlite((10, 25), repeat=1, seed=7)
        second = rc.benchmark_sqlite((10, 25), repeat=1, seed=7)
        self.assertTrue(first["ok"])
        self.assertEqual([row["rows"] for row in first["results"]], [10, 25])
        self.assertEqual(first["seed"], second["seed"])
        for row in first["results"]:
            self.assertGreater(row["insert_seconds"], 0)
            self.assertGreater(row["lookup_seconds"], 0)
            self.assertGreater(row["database_bytes"], 0)
        self.assertEqual(
            [row["dataset_sha256"] for row in first["results"]],
            [row["dataset_sha256"] for row in second["results"]],
        )

    def test_benchmark_rejects_excessive_requests(self):
        with self.assertRaises(ValueError):
            rc.benchmark_sqlite(())
        with self.assertRaises(ValueError):
            rc.benchmark_sqlite((30_000,), repeat=1)
        with self.assertRaises(ValueError):
            rc.benchmark_sqlite((10,), repeat=0)


class BackupCompactionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.folder = Path(self.temporary.name)
        self.database = self.folder / "case.sqlite3"
        self.backup = self.folder / "case.backup.sqlite3"
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT)")
            connection.executemany(
                "INSERT INTO items (value) VALUES (?)",
                [("x" * 512,) for _ in range(400)],
            )
            connection.commit()
            target = sqlite3.connect(self.backup)
            try:
                connection.backup(target)
            finally:
                target.close()
        finally:
            connection.close()

    def tearDown(self):
        self.temporary.cleanup()

    def test_stale_backup_is_refused_and_non_sqlite_is_invalid(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("INSERT INTO items (value) VALUES ('new')")
            connection.commit()
        finally:
            connection.close()
        report = rc.validate_backup(self.database, self.backup)
        self.assertFalse(report["valid"])
        self.assertTrue(any("row counts differ" in reason for reason in report["reasons"]))
        with self.assertRaises(rc.BackupValidationError):
            rc.compact_after_backup(self.database, self.backup)

        junk = self.folder / "junk.sqlite3"
        junk.write_bytes(b"this is not sqlite")
        self.assertFalse(rc.validate_backup(self.database, junk)["valid"])

    def test_compaction_requires_valid_backup_and_can_replace(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("DELETE FROM items WHERE id > 20")
            connection.commit()
        finally:
            connection.close()
        fresh_backup = self.folder / "fresh.sqlite3"
        source = sqlite3.connect(self.database)
        target = sqlite3.connect(fresh_backup)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        self.assertTrue(rc.validate_backup(self.database, fresh_backup)["valid"])

        report = rc.compact_after_backup(self.database, fresh_backup)
        self.assertTrue(report["validated_backup"])
        self.assertFalse(report["replaced"])
        compacted = Path(report["output"])
        self.assertTrue(compacted.is_file())
        self.assertEqual(compacted.suffix, ".sqlite3")
        self.assertEqual(report["integrity"], "ok")

        replaced = rc.compact_after_backup(
            self.database, fresh_backup, output=self.folder / "replacement.sqlite3", replace=True
        )
        self.assertTrue(replaced["replaced"])
        check = sqlite3.connect(self.database)
        try:
            self.assertEqual(
                check.execute("SELECT COUNT(*) FROM items").fetchone()[0], 20
            )
        finally:
            check.close()


class StorageFootprintTests(unittest.TestCase):
    def test_evidence_caches_and_indexes_are_counted_by_category(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            evidence = root / "evidence"
            (evidence / "nested").mkdir(parents=True)
            (evidence / "a.bin").write_bytes(b"12345")
            (evidence / "nested" / "b.bin").write_bytes(b"1234567")
            try:
                (evidence / "link.bin").symlink_to(evidence / "a.bin")
            except (OSError, NotImplementedError):
                pass
            cache = root / "cache"
            cache.mkdir()
            (cache / "entry.cache").write_bytes(b"123")
            index = root / "workspace.sqlite3"
            index.write_bytes(b"12345678")

            report = rc.storage_footprint(
                {"evidence": evidence, "cache": cache, "index": index}
            )
            self.assertEqual(report["total_bytes"], 5 + 7 + 3 + 8)
            self.assertEqual(report["categories"]["evidence"]["files"], 2)
            self.assertEqual(report["categories"]["evidence"]["directories"], 1)
            self.assertEqual(report["categories"]["evidence"]["largest_file"], 7)
            self.assertTrue(report["categories"]["index"]["exists"])
            self.assertGreaterEqual(report["categories"]["evidence"]["symlinks_skipped"], 0)
            self.assertFalse(report["truncated"])

    def test_truncation_and_missing_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for number in range(5):
                (root / f"file-{number}").write_bytes(b"x")
            report = rc.storage_footprint({"files": root}, max_files=2)
            self.assertTrue(report["truncated"])
            self.assertEqual(report["categories"]["files"]["files"], 2)
        missing = rc.storage_footprint({"gone": "/does/not/exist"})
        self.assertFalse(missing["categories"]["gone"]["exists"])


class EvidenceMoveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / "evidence"
        (self.source / "sub").mkdir(parents=True)
        (self.source / "a.txt").write_bytes(b"alpha")
        (self.source / "sub" / "b.txt").write_bytes(b"beta")

    def tearDown(self):
        self.temporary.cleanup()

    def test_plan_execute_and_verify(self):
        destination = self.root / "moved"
        plan = rc.plan_evidence_move(self.source, destination)
        self.assertEqual(plan["total_bytes"], 9)
        self.assertEqual(len(plan["files"]), 2)
        result = rc.execute_evidence_move(plan)
        self.assertTrue(result["verified"])
        self.assertFalse(result["source_removed"])
        self.assertEqual((destination / "sub" / "b.txt").read_bytes(), b"beta")
        self.assertTrue(rc.verify_evidence_plan(plan, destination)["verified"])

    def test_stale_plan_and_unsafe_paths_are_rejected(self):
        destination = self.root / "moved"
        plan = rc.plan_evidence_move(self.source, destination)
        (self.source / "a.txt").write_bytes(b"changed")
        with self.assertRaises(rc.PlanError):
            rc.execute_evidence_move(plan)
        bad = dict(plan)
        bad["files"] = [{"relative": "../escape", "size": 1, "sha256": "0" * 64}]
        with self.assertRaises(rc.PlanError):
            rc.verify_evidence_plan(bad, self.source)

    def test_delete_source_requires_full_verification(self):
        destination = self.root / "moved"
        plan = rc.plan_evidence_move(self.source, destination)
        result = rc.execute_evidence_move(plan, delete_source=True)
        self.assertTrue(result["source_removed"])
        self.assertFalse(self.source.exists())
        self.assertTrue(rc.verify_evidence_plan(plan, destination)["verified"])


class ExternalVolumeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / ".garbage-volume").write_bytes(b"")
        (self.root / "case.bin").write_bytes(b"0123456789")

    def tearDown(self):
        self.temporary.cleanup()

    def test_connected_read_preserves_state(self):
        volume = rc.ExternalVolume(self.root)
        self.assertTrue(volume.connected)
        result = rc.read_preserving_state(volume, "case.bin", chunk_size=4)
        self.assertTrue(result.complete)
        self.assertIsNone(result.error)
        self.assertEqual(result.data, b"0123456789")
        self.assertEqual(result.state["bytes_read"], 10)
        self.assertEqual(result.state["chunks"], 3)
        status = rc.external_volume_status(self.root)
        self.assertTrue(status["connected"])
        self.assertIsNotNone(status["device"])

    def test_disconnect_keeps_partial_data_and_state(self):
        volume = rc.ExternalVolume(self.root)
        connected = volume.snapshot()
        disconnected = rc.VolumeSnapshot(
            connected.root, None, False, False, connected.checked_at
        )
        calls = {"count": 0}

        def flip():
            calls["count"] += 1
            return connected if calls["count"] == 1 else disconnected

        with mock.patch.object(volume, "snapshot", side_effect=flip):
            result = rc.read_preserving_state(volume, "case.bin", chunk_size=4)
            self.assertFalse(result.complete)
            self.assertEqual(result.error, "volume-unavailable")
            self.assertEqual(result.data, b"0123")
            self.assertEqual(result.state["bytes_read"], 4)
            self.assertIn("state", result.state)
            with self.assertRaises(rc.VolumeUnavailableError) as caught:
                volume.check()
        self.assertEqual(caught.exception.state["connected"], False)

    def test_missing_marker_and_unsafe_paths(self):
        (self.root / ".garbage-volume").unlink()
        volume = rc.ExternalVolume(self.root)
        self.assertFalse(volume.connected)
        result = rc.read_preserving_state(volume, "case.bin")
        self.assertEqual(result.error, "volume-unavailable")
        with self.assertRaises(ValueError):
            rc.read_preserving_state(volume, "../escape")
        volume.reconnect()
        result = rc.read_preserving_state(volume, "case.bin")
        self.assertEqual(result.error, "volume-unavailable")


class ParserTimeoutTests(unittest.TestCase):
    def test_family_policy_and_overrides(self):
        self.assertEqual(rc.timeout_for("archive"), 15.0)
        self.assertEqual(rc.timeout_for("unknown-family"), 30.0)
        self.assertEqual(
            rc.timeout_for("archive", overrides={"archive": 2}), 2.0
        )
        with self.assertRaises(ValueError):
            rc.timeout_for("")
        with self.assertRaises(ValueError):
            rc.timeout_for("text", overrides={"text": 0})

    def test_deadline_is_monotonic_and_checkable(self):
        deadline = rc.Deadline(5.0, now=100.0)
        with mock.patch.object(rc.time, "monotonic", return_value=102.0):
            self.assertFalse(deadline.expired)
            deadline.check("test parser")
        with mock.patch.object(rc.time, "monotonic", return_value=106.0):
            self.assertTrue(deadline.expired)
            with self.assertRaises(rc.TimeoutExpiredError):
                deadline.check("test parser")
        report = rc.timeout_policy_report(overrides={"pdf": 12.0})
        self.assertTrue(report["policies"])
        pdf = next(item for item in report["policies"] if item["family"] == "pdf")
        self.assertEqual(pdf["seconds"], 12.0)


class IsolatedParserTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.folder = Path(self.temporary.name)
        self.module = self.folder / "inert_parser.py"
        self.module.write_text(
            textwrap.dedent(
                """
                import time

                def summarize(payload):
                    return {"length": len(payload), "head": payload[:2].hex()}

                def explode(payload):
                    raise ValueError("controlled failure")

                def network(payload):
                    import socket
                    socket.socket()

                def slow(payload):
                    time.sleep(10)
                    return {}
                """
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_execution_is_never_available(self):
        # R02-N5: allow_execution=True used to spawn a real child process.
        # Now every path refuses, with and without the opt-in.
        with mock.patch("subprocess.run",
                        side_effect=AssertionError("subprocess must not start")) as run:
            refusal = rc.isolated_parse(self.module, "summarize", b"hello",
                                        allow_execution=True)
        run.assert_not_called()
        self.assertFalse(refusal["ok"])
        self.assertIsNone(refusal["value"])
        self.assertEqual(refusal["engine"], "disabled")
        self.assertFalse(refusal["timed_out"])
        self.assertEqual(refusal["stdout_bytes"], 0)
        self.assertEqual(refusal["stderr_bytes"], 0)
        self.assertIsNone(refusal["memory_limit_mb"])

    def test_errors_and_network_are_never_reached(self):
        for function in ("summarize", "explode", "network", "slow"):
            with self.subTest(function=function):
                result = rc.isolated_parse(self.module, function, b"x",
                                           timeout_seconds=1, allow_execution=True)
                self.assertFalse(result["ok"])
                self.assertEqual(result["engine"], "disabled")
                self.assertFalse(result["timed_out"])

    def test_execution_requires_explicit_approval(self):
        with mock.patch("subprocess.run",
                        side_effect=AssertionError("subprocess must not start")) as run:
            refusal = rc.isolated_parse(self.module, "summarize", b"hello")
        run.assert_not_called()
        self.assertFalse(refusal["ok"])
        self.assertIsNone(refusal["value"])
        self.assertEqual(refusal["engine"], "disabled")
        self.assertIn("allow_execution=True", refusal["error"])
        self.assertFalse(refusal["timed_out"])
        self.assertEqual(refusal["stdout_bytes"], 0)
        self.assertEqual(refusal["stderr_bytes"], 0)
        self.assertIsNone(refusal["memory_limit_mb"])

    def test_arguments_are_validated(self):
        with self.assertRaises(ValueError):
            rc.isolated_parse(self.folder / "missing.py", "summarize", b"")
        with self.assertRaises(ValueError):
            rc.isolated_parse(self.module, "not-valid", b"")
        with self.assertRaises(TypeError):
            rc.isolated_parse(self.module, "summarize", "not bytes")


class ReferenceLoopTests(unittest.TestCase):
    def test_cycles_are_detected_and_interrupt_the_walk(self):
        node = {"name": "root"}
        node["self"] = node
        with self.assertRaises(rc.ReferenceLoopError) as caught:
            rc.detect_reference_loops(node)
        self.assertIn("self", caught.exception.path)

        collected = rc.detect_reference_loops(node, raise_on_loop=False)
        self.assertFalse(collected["ok"])
        self.assertEqual(len(collected["loops"]), 1)

    def test_shared_references_are_not_false_positives(self):
        shared = [1, 2]
        document = {"a": shared, "b": shared}
        report = rc.detect_reference_loops(document)
        self.assertTrue(report["ok"])
        self.assertEqual(report["containers"], 2)
        self.assertGreater(report["items"], 0)

    def test_limits_and_flat_inputs(self):
        with self.assertRaises(rc.LimitsError):
            rc.detect_reference_loops([1, 2, 3], max_items=2)
        deep = [1]
        for _ in range(5):
            deep = [deep]
        with self.assertRaises(rc.LimitsError):
            rc.detect_reference_loops(deep, max_depth=2)
        self.assertTrue(rc.detect_reference_loops("plain")["ok"])

    def test_json_pointer_reference_cycles(self):
        document = {
            "definitions": {
                "a": {"$ref": "#/definitions/b"},
                "b": {"$ref": "#/definitions/a"},
            }
        }
        with self.assertRaises(rc.ReferenceLoopError):
            rc.detect_json_ref_loops(document)
        collected = rc.detect_json_ref_loops(document, raise_on_loop=False)
        self.assertFalse(collected["ok"])
        self.assertEqual(collected["refs"], 2)
        clean = {"definitions": {"a": {"value": 1}}, "use": {"$ref": "#/definitions/a"}}
        self.assertTrue(rc.detect_json_ref_loops(clean)["ok"])


if __name__ == "__main__":
    unittest.main()
