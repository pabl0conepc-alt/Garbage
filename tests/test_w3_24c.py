"""Tests for area 24 ideas G-1185..G-1200 implemented in W3-24C.

All payloads, sources and archives are synthetic and generated in memory or in
temporary directories. No test opens a socket, downloads a tool, executes a
compiled helper or modifies an application database.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import zipfile
from pathlib import Path

from garbage_intel import parser_limits
from garbage_intel import reliability_assurance as ra

import tempfile
import unittest


class FuzzHarnessTests(unittest.TestCase):
    def test_cases_are_deterministic_and_bounded(self):
        first = ra.make_fuzz_cases(seed=1186, count=12, size=256)
        second = ra.make_fuzz_cases(seed=1186, count=12, size=256)
        self.assertEqual([case.to_dict() for case in first], [case.to_dict() for case in second])
        self.assertEqual(len(first), 12)
        self.assertTrue(all(case.size == 256 for case in first))
        self.assertEqual(ra.fuzz_payload(first[0]), ra.fuzz_payload(second[0]))
        self.assertTrue(all(len(ra.fuzz_payload(case)) == 256 for case in first))

    def test_payload_starts_with_a_synthetic_magic_prefix(self):
        case = next(c for c in ra.make_fuzz_cases(count=8) if c.name.startswith("png-"))
        self.assertTrue(ra.fuzz_payload(case).startswith(b"\x89PNG\r\n\x1a\n"))

    def test_fuzz_reports_failure_without_echoing_payload(self):
        def parser(payload: bytes) -> str:
            if payload.startswith(b"\x7fELF"):
                raise ValueError("synthetic failure")
            return "ok"

        report = ra.fuzz_parsers({"header": parser}, max_seconds=10.0)
        self.assertFalse(report["ok"])
        self.assertTrue(report["failures"])
        self.assertTrue(all(f["exception"] == "ValueError" for f in report["failures"]))
        self.assertFalse(any("ELF" in str(entry) for entry in report["results"]))

    def test_fuzz_rejects_invalid_requests(self):
        with self.assertRaises(ValueError):
            ra.make_fuzz_cases(count=0)
        with self.assertRaises(ValueError):
            ra.make_fuzz_cases(size=ra.MAX_PAYLOAD_BYTES + 1)
        with self.assertRaises(ValueError):
            ra.fuzz_parsers({})
        with self.assertRaises(TypeError):
            ra.fuzz_parsers({"bad": "not callable"})


class CrashCorpusTests(unittest.TestCase):
    def test_record_replay_and_minimize(self):
        def boom_parser(data: bytes) -> None:
            if b"BOOM" in data:
                raise ValueError("synthetic crash")

        corpus = ra.CrashCorpus()
        corpus.record("boom-1", "header", b"xxxxBOOMyyyy", "ValueError", seed=7)
        replay = corpus.replay(boom_parser)
        self.assertTrue(replay["all_reproduced"])
        result = corpus.minimize("boom-1", boom_parser, max_calls=128)
        self.assertTrue(result["reproduces"])
        self.assertLess(result["minimized_bytes"], result["original_bytes"])
        stored = base64.b64decode(corpus.to_json()["records"][0]["payload_base64"])
        self.assertIn(b"BOOM", stored)
        self.assertEqual(corpus.report()["entries"][0]["bytes"], result["minimized_bytes"])

    def test_replay_detects_a_fixed_parser(self):
        corpus = ra.CrashCorpus()
        corpus.record("fixed", "p", b"bad", "ValueError")
        replay = corpus.replay(lambda data: "ok")
        self.assertFalse(replay["all_reproduced"])
        self.assertIsNone(replay["entries"][0]["observed_exception"])

    def test_json_round_trip_and_validation(self):
        corpus = ra.CrashCorpus()
        record = corpus.record("case", "p", b"\x00payload\xff", "TypeError", seed=11)
        restored = ra.CrashCorpus.from_json(corpus.to_json())
        self.assertEqual(restored.report()["entries"], corpus.report()["entries"])
        replay = restored.replay(
            lambda data: (_ for _ in ()).throw(TypeError("x")) if data == record.payload else None
        )
        self.assertTrue(replay["all_reproduced"])
        with self.assertRaises(ValueError):
            ra.CrashCorpus.from_json({"schema_version": 99})
        with self.assertRaises(ValueError):
            corpus.record("empty", "p", b"", "ValueError")


class BuildAssuranceTests(unittest.TestCase):
    def test_sanitizer_plan_is_inert_and_curated(self):
        plan = ra.sanitizer_plan()
        self.assertEqual(plan["profile"], "asan+ubsan")
        self.assertIn("-fsanitize=address,undefined", plan["c_flags"])
        self.assertTrue(any("-fsanitize=address,undefined" in step for step in plan["steps"]))
        with self.assertRaises(ValueError):
            ra.sanitizer_plan("unknown")

    def test_ci_plan_and_config_check(self):
        plan = ra.ci_assurance_plan()
        self.assertTrue(any(item["tool"] == "cppcheck" for item in plan["static_analysis"]))
        self.assertTrue(any(item["tool"] == "cargo-clippy" for item in plan["static_analysis"]))
        text = "\n".join(plan["native"]["steps"]) + "\ncppcheck native/c\ncargo clippy\n"
        result = ra.check_ci_config(text)
        self.assertTrue(result["ok"], result["missing"])
        self.assertTrue(ra.check_ci_config("run tests")["missing"])

    def test_tool_inventory_accepts_injected_availability(self):
        available = {"python3": "/usr/bin/python3", "make": "/usr/bin/make", "cc": "/usr/bin/cc"}
        report = ra.build_tool_inventory(available)
        self.assertTrue(report["ok"])
        self.assertEqual(report["missing_required"], [])
        missing = ra.build_tool_inventory({"python3": "/usr/bin/python3"})
        self.assertEqual(missing["missing_required"], ["make"])
        self.assertFalse(missing["ok"])

    def test_release_toolchain_report_checks_python_version(self):
        available = {"python3": "/usr/bin/python3", "make": "/usr/bin/make"}
        report = ra.release_toolchain_report(available, python_version="3.10.0")
        self.assertTrue(report["ok"])
        with self.assertRaises(ValueError):
            ra.release_toolchain_report(available, python_version="3.9.9")


class ZipappTests(unittest.TestCase):
    def _build_archive(
        self,
        directory: Path,
        extra: dict[str, str] | None = None,
        name: str = "app.pyz",
        bad_manifest: bool = False,
    ) -> Path:
        archive = directory / name
        members = {
            "__main__": "print('ok')\n",
            "garbage_intel/__init__": "VALUE = 1\n",
            "garbage_intel/pure": "import json\n\ndef run():\n    return 1\n",
        }
        if extra:
            members.update(extra)
        with zipfile.ZipFile(archive, "w") as bundle:
            for name, text in members.items():
                bundle.writestr(name + ".py", text)
            if bad_manifest:
                manifest = "# GARBAGE zipapp manifest v1 (SHA-256)\n" + "0" * 64 + "  __main__.py\n"
            else:
                lines = ["# GARBAGE zipapp manifest v1 (SHA-256)"]
                for entry in sorted(members):
                    digest = hashlib.sha256(members[entry].encode("utf-8")).hexdigest()
                    lines.append(f"{digest}  {entry}.py")
                manifest = "\n".join(lines) + "\n"
            bundle.writestr("MANIFEST.sha256", manifest)
        return archive

    def test_clean_synthetic_zipapp_passes(self):
        with tempfile.TemporaryDirectory(prefix="w3-24c-zip-") as root:
            archive = self._build_archive(Path(root))
            report = ra.inspect_zipapp(archive)
            self.assertTrue(report["ok"], report["issues"])
            self.assertEqual(report["manifest"]["verified"], 3)
            self.assertEqual(report["third_party_imports"], [])

    def test_third_party_import_and_broken_manifest_are_flagged(self):
        with tempfile.TemporaryDirectory(prefix="w3-24c-zip-") as root:
            archive = self._build_archive(
                Path(root), {"vendor": "import requests\n"}
            )
            report = ra.inspect_zipapp(archive)
            self.assertFalse(report["ok"])
            self.assertIn("requests", report["third_party_imports"])
            bad_archive = self._build_archive(Path(root), name="bad.pyz", bad_manifest=True)
            second = ra.inspect_zipapp(bad_archive)
            self.assertFalse(second["ok"])
            self.assertIn("__main__.py", second["manifest"]["mismatches"])

    def test_unsafe_path_and_missing_member_are_flagged(self):
        with tempfile.TemporaryDirectory(prefix="w3-24c-zip-") as root:
            archive = Path(root) / "bad.pyz"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr("../escape.py", "VALUE = 1\n")
            report = ra.inspect_zipapp(archive)
            self.assertFalse(report["ok"])
            self.assertTrue(any("parent segment" in issue for issue in report["issues"]))
            self.assertTrue(any("missing required member" in issue for issue in report["issues"]))


class InstallPathTests(unittest.TestCase):
    def test_all_profiles_import_the_probe(self):
        report = ra.check_install_paths()
        self.assertTrue(report["ok"], report["issues"])
        self.assertEqual([entry["profile"] for entry in report["entries"]], list(ra.INSTALL_PATH_PROFILES))
        self.assertTrue(all(entry["ok"] for entry in report["entries"]))

    def test_restricted_profile_reports_applied_mode(self):
        report = ra.check_install_paths(("restricted",))
        entry = report["entries"][0]
        self.assertEqual(entry["restricted_applied"], ra.os.name == "posix")

    def test_unknown_profile_is_rejected(self):
        with self.assertRaises(ValueError):
            ra.check_install_paths(("network-share",))


class UpgradeMatrixTests(unittest.TestCase):
    def test_every_migration_prefix_upgrades_cleanly(self):
        report = ra.upgrade_matrix()
        self.assertTrue(report["ok"])
        self.assertEqual(len(report["versions"]), report["highest_version"] + 1)
        self.assertTrue(all(entry["consistent"] for entry in report["versions"]))

    def test_subset_and_invalid_version(self):
        report = ra.upgrade_matrix((0, 3, 8))
        self.assertEqual([entry["version"] for entry in report["versions"]], [0, 3, 8])
        with self.assertRaises(ValueError):
            ra.upgrade_matrix((999,))


class ApiCompatibilityTests(unittest.TestCase):
    OLD = "def alpha(a, b=1):\n    return a\n\nclass Box:\n    def open(self, path):\n        return path\n"
    NEW = "def alpha(a, b=1):\n    return a\n\ndef beta():\n    return 2\n\nclass Box:\n    def open(self, path):\n        return path\n"

    def test_extract_public_signatures(self):
        surface = ra.extract_api_surface(self.OLD)
        self.assertEqual(surface["alpha"], "(a, b = 1)")
        self.assertEqual(surface["Box"], "class")
        self.assertEqual(surface["Box.open"], "(self, path)")

    def test_minor_allows_addition_but_not_removal(self):
        added = ra.api_compatibility_report(self.OLD, self.NEW, "minor")
        self.assertTrue(added["ok"])
        self.assertEqual(added["added"], ["beta"])
        removed = ra.api_compatibility_report(self.NEW, self.OLD, "minor")
        self.assertFalse(removed["ok"])
        self.assertEqual(removed["removed"], ["beta"])

    def test_patch_rejects_addition_and_major_allows_removal(self):
        self.assertFalse(ra.api_compatibility_report(self.OLD, self.NEW, "patch")["ok"])
        self.assertTrue(ra.api_compatibility_report(self.NEW, self.OLD, "major")["ok"])

    def test_signature_change_is_breaking_on_minor(self):
        changed = "def alpha(a, b=2):\n    return a\n"
        result = ra.compare_api_surfaces(ra.extract_api_surface(self.OLD), ra.extract_api_surface(changed))
        self.assertEqual(result["changed"], ["alpha"])
        self.assertFalse(result["ok"])


class RouteContractTests(unittest.TestCase):
    SOURCE = '''\
import re
_ID_PATTERN = r"[a-z0-9-]+"
ROUTES: tuple = (
    ("GET", re.compile(r"^/api/health$"), "api_health", 1024),
    ("GET", re.compile(rf"^/api/items/{_ID_PATTERN}$"), "api_item_get", 2048),
)

def handler():
    return None
'''

    def test_extract_routes_resolves_constants(self):
        routes = ra.extract_routes(self.SOURCE)
        self.assertEqual(len(routes), 2)
        self.assertEqual(routes[0]["path"], "^/api/health$")
        self.assertEqual(routes[1]["path"], "^/api/items/[a-z0-9-]+$")
        self.assertEqual(routes[1]["body_limit"], "2048")

    def test_decorator_routes_are_supported(self):
        source = '@app.get("/api/ping")\ndef ping():\n    return 1\n'
        routes = ra.extract_routes(source)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["method"], "GET")
        self.assertEqual(routes[0]["source"], "decorator")

    def test_render_diff_and_check(self):
        routes = ra.extract_routes(self.SOURCE)
        rendered = ra.render_route_contracts(routes)
        self.assertIn("| GET | ^/api/health$ | api_health | 1024 | ROUTES |", rendered)
        self.assertEqual(ra.check_route_contracts(self.SOURCE, rendered)["diff"], "")
        changed = ra.diff_route_contracts(rendered, rendered.replace("api_health", "api_status"))
        self.assertIn("-| GET | ^/api/health$", changed)
        self.assertFalse(ra.check_route_contracts(self.SOURCE, rendered + "extra\n")["ok"])


class BenchmarkSnapshotTests(unittest.TestCase):
    REPORT = {
        "results": [
            {
                "parser": "entropy",
                "dataset": {"kind": "bytes", "size_bytes": 1024},
                "engines": {
                    "fallback": {"available": True, "median_seconds": 0.01, "peak_bytes": 1000},
                    "native": {"available": False, "median_seconds": None, "peak_bytes": None},
                },
            }
        ]
    }

    def test_normalize_snapshot_round_trip(self):
        metrics = ra.normalize_benchmark_report(self.REPORT)
        self.assertEqual(list(metrics), ["entropy|bytes|1024|fallback"])
        with tempfile.TemporaryDirectory(prefix="w3-24c-bench-") as root:
            path = Path(root) / "snapshot.json"
            ra.write_benchmark_snapshot(metrics, path)
            self.assertEqual(ra.read_benchmark_snapshot(path), metrics)

    def test_regression_detection(self):
        metrics = ra.normalize_benchmark_report(self.REPORT)
        slower = {"entropy|bytes|1024|fallback": {"median_seconds": 0.02, "peak_bytes": 1000}}
        comparison = ra.compare_benchmark_snapshots(metrics, slower)
        self.assertFalse(comparison["ok"])
        self.assertEqual(comparison["regressions"][0]["key"], "entropy|bytes|1024|fallback")
        stable = ra.compare_benchmark_snapshots(metrics, metrics)
        self.assertTrue(stable["ok"])
        self.assertEqual(stable["regressions"], [])

    def test_tampered_snapshot_id_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="w3-24c-bench-") as root:
            path = Path(root) / "snapshot.json"
            ra.write_benchmark_snapshot({"a": {"median_seconds": 1.0, "peak_bytes": 2}}, path)
            data = json.loads(path.read_text(encoding="utf-8"))
            data["metrics"]["a"]["median_seconds"] = 9.0
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                ra.read_benchmark_snapshot(path)


class MemoryProfileTests(unittest.TestCase):
    def test_presets_are_frozen_and_map_to_limits(self):
        economy = ra.memory_profile("economy")
        standard = ra.memory_profile("standard")
        self.assertLess(economy.max_expansion_bytes, standard.max_expansion_bytes)
        self.assertLess(economy.cache_entries, standard.cache_entries)
        limits = ra.profile_limits(economy)
        self.assertIsInstance(limits, parser_limits.Limits)
        self.assertEqual(limits.max_expansion_bytes, economy.max_expansion_bytes)
        with self.assertRaises(Exception):
            economy.max_items = 1

    def test_settings_and_ram_tiers(self):
        profile = ra.memory_profile("economy")
        settings = ra.profile_settings(profile)
        self.assertEqual(settings["batch_size"], profile.batch_size)
        self.assertIs(ra.economy_for_ram(1024), ra.ECONOMY_PROFILE)
        self.assertIs(ra.economy_for_ram(4096), ra.STANDARD_PROFILE)
        with self.assertRaises(ValueError):
            ra.memory_profile("unknown")


class GapClosureTests(unittest.TestCase):
    """Regressions for the W10 audit of G-1185..G-1200 (W10_GAP_24C)."""

    API_SOURCE = Path(__file__).resolve().parent.parent / "garbage_intel" / "api.py"

    def test_string_paths_are_read_for_api_and_route_extraction(self):
        # The published usage examples pass filenames as plain strings; they
        # used to be parsed as source text, yielding empty surfaces/routes.
        by_path = ra.extract_api_surface(self.API_SOURCE)
        by_string = ra.extract_api_surface(str(self.API_SOURCE))
        self.assertGreater(len(by_path), 100)
        self.assertEqual(by_string, by_path)
        routes_by_path = ra.extract_routes(self.API_SOURCE)
        routes_by_string = ra.extract_routes(str(self.API_SOURCE))
        # Every route the server registers is found (no fixed number: the
        # surface grows; W13 took it from 190 to 297).
        from garbage_intel import api

        self.assertEqual(len(routes_by_path), len(api.ROUTES))
        self.assertEqual(routes_by_string, routes_by_path)

    def test_string_paths_do_not_hide_api_signature_changes(self):
        with tempfile.TemporaryDirectory(prefix="w3-24c-gap-api-") as root:
            old = Path(root) / "old.py"
            new = Path(root) / "new.py"
            old.write_text("def alpha(a, b=1):\n    return a\n", encoding="utf-8")
            new.write_text("def alpha(a, b=2):\n    return a\n", encoding="utf-8")
            report = ra.api_compatibility_report(str(old), str(new), "minor")
            self.assertEqual(report["changed"], ["alpha"])
            self.assertFalse(report["ok"])

    def test_literal_source_strings_are_still_supported(self):
        old = "def alpha(a, b=1):\n    return a\n"
        new = old + "\ndef beta():\n    return 2\n"
        report = ra.api_compatibility_report(old, new, "minor")
        self.assertEqual(report["added"], ["beta"])
        self.assertTrue(report["ok"])
        source = '@app.get("/api/ping")\ndef ping():\n    return 1\n'
        self.assertEqual(len(ra.extract_routes(source)), 1)

    def test_zipapp_network_imports_are_a_failure_even_when_nested(self):
        for source in (
            "import socket\nVALUE = 1\n",
            "def run():\n    import ssl\n    return 1\n",
        ):
            with self.subTest(source=source), tempfile.TemporaryDirectory(
                prefix="w3-24c-gap-zip-"
            ) as root:
                archive = Path(root) / "network.pyz"
                with zipfile.ZipFile(archive, "w") as bundle:
                    bundle.writestr("__main__.py", source)
                    bundle.writestr("garbage_intel/__init__.py", "VALUE = 1\n")
                report = ra.inspect_zipapp(archive)
                self.assertFalse(report["ok"])
                self.assertTrue(report["top_level_network_imports"])
                self.assertTrue(any("network imports" in i for i in report["issues"]))

    def test_positional_only_change_is_detected_as_breaking(self):
        old = ra.extract_api_surface("def f(a, /, b=1):\n    return a\n")
        new = ra.extract_api_surface("def f(a, b=1):\n    return a\n")
        self.assertIn("/", old["f"])
        self.assertEqual(ra.compare_api_surfaces(old, new)["changed"], ["f"])

    def test_patch_verdict_distinguishes_additions_from_breaking_changes(self):
        old = ra.extract_api_surface("def a():\n    return 1\n")
        new = ra.extract_api_surface("def a():\n    return 1\ndef b():\n    return 2\n")
        addition = ra.compare_api_surfaces(old, new, "patch")
        self.assertFalse(addition["ok"])
        self.assertEqual(addition["verdict"], "requires-minor-bump")
        breaking = ra.compare_api_surfaces(new, old, "patch")
        self.assertEqual(breaking["verdict"], "requires-major-bump")

    def test_zero_baseline_measurements_are_regressions(self):
        baseline = {"a": {"median_seconds": 0.0, "peak_bytes": 10}}
        slower = {"a": {"median_seconds": 5.0, "peak_bytes": 10}}
        result = ra.compare_benchmark_snapshots(baseline, slower)
        self.assertFalse(result["ok"])
        self.assertEqual(result["regressions"][0]["kind"], "regression")
        self.assertIn("no usable baseline time", result["regressions"][0]["reasons"])
        self.assertTrue(ra.compare_benchmark_snapshots(baseline, baseline)["ok"])
        peak_baseline = {"a": {"median_seconds": 1.0, "peak_bytes": 0}}
        bigger = {"a": {"median_seconds": 1.0, "peak_bytes": 100}}
        peak_result = ra.compare_benchmark_snapshots(peak_baseline, bigger)
        self.assertFalse(peak_result["ok"])
        self.assertIn("no usable baseline peak", peak_result["regressions"][0]["reasons"])

    def test_economy_profile_accepts_small_ram_sizes(self):
        self.assertIs(ra.economy_for_ram(64), ra.ECONOMY_PROFILE)
        self.assertIs(ra.economy_for_ram(128), ra.ECONOMY_PROFILE)
        with self.assertRaises(ValueError):
            ra.economy_for_ram(0)

    def test_every_implemented_id_is_named_in_a_public_docstring(self):
        ids_to_symbols = {
            "G-1186": ra.make_fuzz_cases,
            "G-1187": ra.CrashCorpus,
            "G-1188": ra.sanitizer_plan,
            "G-1189": ra.ci_assurance_plan,
            "G-1190": ra.check_ci_config,
            "G-1191": ra.release_toolchain_report,
            "G-1194": ra.inspect_zipapp,
            "G-1195": ra.check_install_paths,
            "G-1196": ra.upgrade_matrix,
            "G-1197": ra.extract_api_surface,
            "G-1198": ra.extract_routes,
            "G-1199": ra.compare_benchmark_snapshots,
            "G-1200": ra.memory_profile,
        }
        for identifier, symbol in ids_to_symbols.items():
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, symbol.__doc__ or "")
        for skipped in ("G-1185", "G-1192", "G-1193"):
            self.assertIn(skipped, ra.__doc__ or "")

    def test_module_keeps_its_offline_import_contract(self):
        banned = {
            "socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp",
            "subprocess", "ftplib", "smtplib",
        }
        tree = ast.parse(Path(ra.__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & banned)


if __name__ == "__main__":
    unittest.main()
