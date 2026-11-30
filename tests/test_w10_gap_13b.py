"""W10 gap closure for the W3-13b block (G-0618..G-0634).

Four checks are applied to every ID: the implementation is present, the public
API docstring cites the ID, a nominal in-memory scenario succeeds, and the
module stays offline/stdlib-only while respecting the stated non-goals.

Affected tests::

    python3 -m unittest tests.test_w3_13b tests.test_w3_13c tests.test_w10_gap_13b -v
"""

from __future__ import annotations

import ast
import inspect
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import vuln_lifecycle as vl
from garbage_intel.errors import ValidationError
from garbage_intel.vuln_lifecycle import (
    ECOSYSTEMS,
    ExceptionRegistry,
    FixEvidenceStore,
    ImportLedger,
    TriageQueue,
    age_report,
    analyze_reachability,
    build_dependency_map,
    classify_fix,
    classify_scope,
    compare_scans,
    coverage_report,
    detect_backports,
    flags_for_case_review,
    group_findings,
    import_dependency_analysis,
    lifecycle_timeline,
    record_fix_evidence,
    record_import,
    reappearing_findings,
    recurring_report,
    summarize_timelines,
    version_range_key,
    vulnerability_age,
)

MODULE_PATH = Path("garbage_intel/vuln_lifecycle.py")

# Public symbols that must name the catalogue idea they implement.
REQUIRED_IDS = {
    "classify_fix": ("G-0618",),
    "detect_backports": ("G-0618",),
    "FixEvidence": ("G-0619",),
    "FixEvidenceStore": ("G-0619",),
    "record_fix_evidence": ("G-0618", "G-0619"),
    "DependencyNode": ("G-0620",),
    "DependencyEdge": ("G-0620",),
    "DependencyMap": ("G-0620",),
    "build_dependency_map": ("G-0620",),
    "ReachableFinding": ("G-0621",),
    "ReachabilityReport": ("G-0621",),
    "analyze_reachability": ("G-0621",),
    "reachable_vulnerabilities": ("G-0621",),
    "ScopeDecision": ("G-0622",),
    "classify_scope": ("G-0622",),
    "scope_report": ("G-0622",),
    "FindingGroup": ("G-0623",),
    "version_range_key": ("G-0623",),
    "group_findings": ("G-0623",),
    "TriageDecision": ("G-0624",),
    "QueueItem": ("G-0624",),
    "TriageQueue": ("G-0624",),
    "TemporaryException": ("G-0625",),
    "ExceptionRegistry": ("G-0625", "G-0626"),
    "ReviewFlag": ("G-0626",),
    "flags_for_case_review": ("G-0626",),
    "vulnerability_age": ("G-0627",),
    "AgeEntry": ("G-0627",),
    "age_report": ("G-0627",),
    "Timeline": ("G-0628",),
    "lifecycle_timeline": ("G-0628",),
    "summarize_timelines": ("G-0628",),
    "RecurringEntry": ("G-0629",),
    "recurring_report": ("G-0629",),
    "VersionObservation": ("G-0630",),
    "Reappearance": ("G-0630",),
    "reappearing_findings": ("G-0630",),
    "StateChange": ("G-0631",),
    "ScanComparison": ("G-0631",),
    "compare_scans": ("G-0631",),
    "CoverageGap": ("G-0632",),
    "coverage_report": ("G-0632",),
    "coverage_gaps": ("G-0632",),
    "ScannerRun": ("G-0633",),
    "ImportLedger": ("G-0633",),
    "record_import": ("G-0633",),
    "DependencyRecord": ("G-0634",),
    "import_dependency_analysis": ("G-0634",),
    "import_npm_dependencies": ("G-0634",),
    "import_pypi_dependencies": ("G-0634",),
    "import_maven_dependencies": ("G-0634",),
    "import_go_dependencies": ("G-0634",),
    "import_cargo_dependencies": ("G-0634",),
    "import_gem_dependencies": ("G-0634",),
    "import_nuget_dependencies": ("G-0634",),
}

METHOD_IDS = {
    "DependencyMap.paths": ("G-0620",),
    "ExceptionRegistry.flags": ("G-0626",),
    "ImportLedger.record": ("G-0633",),
}

FORBIDDEN_IMPORTS = {
    "socket", "sqlite3", "requests", "urllib", "http", "subprocess",
    "pathlib", "shutil", "garbage_intel.db", "garbage_intel.api",
    "garbage_intel.web",
}
FORBIDDEN_CALLS = {"open", "exec", "eval", "__import__"}


class GapClosureTests(unittest.TestCase):
    def test_public_api_docstrings_cite_their_ids(self):
        for name, expected in REQUIRED_IDS.items():
            doc = inspect.getdoc(getattr(vl, name)) or ""
            for gap_id in expected:
                self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")
        for path, expected in METHOD_IDS.items():
            owner, method = path.split(".")
            doc = inspect.getdoc(getattr(getattr(vl, owner), method)) or ""
            for gap_id in expected:
                self.assertIn(gap_id, doc, f"{path} must cite {gap_id}")

    def test_single_module_hosts_the_whole_block(self):
        """No parallel module was created for this catalogue interval."""
        self.assertTrue(vl.__file__.replace("\\", "/").endswith("garbage_intel/vuln_lifecycle.py"))
        self.assertEqual([name for name in REQUIRED_IDS if name not in vl.__all__], [])
        folder = Path(vl.__file__).resolve().parent
        self.assertFalse(
            [path.name for path in folder.glob("vuln_lifecycle_13*.py")],
            "a duplicate 13b module must not be shipped",
        )

    def test_module_is_offline_stdlib_only(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Call):
                target = node.func
                if isinstance(target, ast.Name):
                    called.add(target.id)
                elif isinstance(target, ast.Attribute):
                    called.add(target.attr)
        self.assertFalse(
            {name for name in imported if name in FORBIDDEN_IMPORTS or name.split(".")[0] in FORBIDDEN_IMPORTS},
            "forbidden imports found",
        )
        self.assertFalse(called & FORBIDDEN_CALLS, called & FORBIDDEN_CALLS)

    def test_no_network_is_needed_for_the_block(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("network access attempted")

        with patch.object(socket, "socket", forbidden), patch.object(socket, "create_connection", forbidden):
            self.assertEqual(classify_fix("backport to 1.2"), "backport")
            report = analyze_reachability(
                {"components": [{"bom-ref": "a", "name": "a"}]},
                [{"component": "a", "cve": "CVE-1"}],
            )
            self.assertEqual(len(report.reachable), 1)
            self.assertEqual(len(import_dependency_analysis([{"name": "a", "version": "1"}])), 1)


class NominalByIdTests(unittest.TestCase):
    """One successful, in-memory scenario for each ID of the interval."""

    def test_g0618_backport_from_text(self):
        store = FixEvidenceStore()
        evidence = record_fix_evidence(
            store, package="lib", advisory="GHSA-1", version="1.9.9",
            evidence="backported to 1.9.9", source="changelog",
        )
        self.assertEqual(evidence.kind, "backport")
        self.assertEqual(len(detect_backports([], fixes=[evidence.as_dict()])), 1)
        self.assertEqual(classify_fix("2.0.0"), "version-only")

    def test_g0619_evidence_indexed_by_package_and_advisory(self):
        store = FixEvidenceStore()
        first = record_fix_evidence(store, package="lib", advisory="GHSA-1", evidence="backport")
        record_fix_evidence(store, package="lib", advisory="GHSA-2", evidence="upgrade")
        self.assertEqual(store.get("lib", "GHSA-1"), (first,))
        self.assertEqual(len(store.for_package("lib")), 2)
        self.assertEqual(len(store.for_advisory("ghsa-1")), 1)

    def test_g0620_map_paths(self):
        graph = build_dependency_map(
            [{"id": "host", "components": [{"name": "lib"}]}],
            findings=[{"asset": "host", "component": "lib", "cve": "CVE-1", "advisory": "GHSA-1"}],
        )
        paths = graph.paths(("asset", "host"), ("advisory", "GHSA-1"))
        self.assertTrue(paths)
        self.assertEqual(paths[0][0], ("asset", "host"))

    def test_g0621_reachability(self):
        document = {
            "metadata": {"component": {"bom-ref": "app", "name": "app"}},
            "components": [
                {"bom-ref": "app", "name": "app"},
                {"bom-ref": "lib", "name": "lib", "parent_bom_ref": "app"},
            ],
        }
        report = analyze_reachability(document, [{"component": "lib", "cve": "CVE-1"}])
        self.assertEqual(report.reachable[0].path, ("app", "lib"))
        self.assertEqual(report.missing_components, ())

    def test_g0622_explicit_scopes(self):
        self.assertEqual(classify_scope({"bom-ref": "a", "scope": "compile"}).scope, "production")
        self.assertEqual(classify_scope({"bom-ref": "b", "scope": "provided"}).scope, "build")
        self.assertEqual(classify_scope({"bom-ref": "c", "classifier": "tests"}).scope, "test")
        self.assertEqual(classify_scope({"bom-ref": "d", "dev": True}).scope, "development")

    def test_g0623_duplicate_grouping(self):
        findings = [
            {"rule": "R1", "asset": "host", "component": "lib", "version": "1.0", "raw_ref": "a"},
            {"rule": "R1", "asset": "host", "component": "lib", "version": "1.0", "raw_ref": "b"},
        ]
        groups = group_findings(findings)
        self.assertEqual(len(groups), 1)
        self.assertEqual((groups[0].count, groups[0].raw_refs), (2, ("a", "b")))
        self.assertEqual(version_range_key({"min": "1.0", "max": "2.0"}), ">=1.0,<2.0")

    def test_g0624_justified_decision_history(self):
        queue = TriageQueue()
        queue.enqueue("f1", severity="high", at="2026-01-01T00:00:00Z")
        item = queue.decide("f1", "fixed", reason="patched", actor="team-a", at="2026-01-02T00:00:00Z")
        self.assertEqual(item.state, "fixed")
        self.assertEqual([entry.decision for entry in queue.history("f1")], ["fixed"])

    def test_g0625_temporary_exception(self):
        registry = ExceptionRegistry()
        registry.grant("f1", owner="team-a", reason="vendor fix pending",
                       expires_on="2026-02-01", granted_on="2026-01-01T00:00:00Z")
        self.assertEqual(len(registry.active("2026-01-15")), 1)
        self.assertEqual(len(registry.expired("2026-02-02")), 1)
        with self.assertRaises(ValidationError):
            registry.grant("f2", owner="team-a", reason="", expires_on="2026-02-01")

    def test_g0626_expired_review_flag(self):
        registry = ExceptionRegistry()
        registry.grant("f1", owner="team-a", reason="pending", expires_on="2026-01-10")
        flags = flags_for_case_review(registry, ["f1"], "2026-01-15")
        self.assertEqual(len(flags), 1)
        self.assertEqual((flags[0].label, flags[0].days_overdue), ("EXPIRED", 5))

    def test_g0627_age(self):
        self.assertEqual(vulnerability_age("2026-01-01", reference="2026-01-31"), 30)
        entries = age_report([{"id": "f1", "first_seen": "2026-01-01"}], reference="2026-02-01")
        self.assertEqual((entries[0].age_days, entries[0].bucket), (31, "31-90d"))

    def test_g0628_lifecycle_timeline(self):
        timeline = lifecycle_timeline({
            "id": "f1",
            "detected_at": "2026-01-01T00:00:00Z",
            "accepted_at": "2026-01-01T01:00:00Z",
            "fixed_at": "2026-01-02T00:00:00Z",
            "verified_at": "2026-01-03T00:00:00Z",
        })
        self.assertEqual(timeline.durations["detection_to_acceptance"], 3600)
        self.assertEqual(timeline.warnings, ())
        self.assertEqual(summarize_timelines([timeline])["fix_to_verification"]["count"], 1)

    def test_g0629_recurring_report(self):
        entries = recurring_report([
            {"package": "lib", "family": "web", "id": "f1", "asset": "a"},
            {"package": "lib", "family": "web", "id": "f2", "asset": "b"},
        ])
        self.assertEqual((entries[0].occurrences, entries[0].distinct_findings), (2, 2))

    def test_g0630_reappearance(self):
        observations = [
            {"finding_id": "f1", "version": "1.0", "status": "open", "observed_on": "2026-01-01"},
            {"finding_id": "f1", "version": "1.1", "status": "fixed", "observed_on": "2026-01-02"},
            {"finding_id": "f1", "version": "1.2", "status": "open", "observed_on": "2026-01-03"},
        ]
        result = reappearing_findings(observations)
        self.assertEqual(len(result), 1)
        self.assertEqual((result[0].absent_version, result[0].reappeared_version), ("1.1", "1.2"))

    def test_g0631_scan_comparison(self):
        previous = [{"tool": "gvm", "id": "R1", "target": "h", "severity": "medium"}]
        current = [
            {"tool": "gvm", "id": "R1", "target": "h", "severity": "high"},
            {"tool": "gvm", "id": "R2", "target": "h", "severity": "low"},
        ]
        comparison = compare_scans(previous, current)
        self.assertEqual((comparison.previous_count, comparison.current_count), (1, 2))
        self.assertEqual(len(comparison.added), 1)
        self.assertIn("aumentou", comparison.changes[0].explanation)

    def test_g0632_coverage_gaps(self):
        report = coverage_report(
            [{"id": "host-a"}, {"id": "host-b"}],
            scanned=[{"asset": "host-a", "scanned_at": "2026-01-01T00:00:00Z", "tool": "gvm"}],
            reference="2026-01-02T00:00:00Z",
        )
        self.assertEqual((report["covered"], report["missing"]), (1, 1))
        self.assertEqual(report["gaps"][0].reason, "no_scan")

    def test_g0633_import_ledger(self):
        ledger = ImportLedger()
        run = record_import(
            ledger, tool="gvm", version="22.7", config={"profile": "full", "password": "hunter2"},
            findings=[1, 2], imported_at="2026-01-01T00:00:00Z",
        )
        self.assertEqual(run.version, "22.7")
        self.assertEqual(run.config["profile"], "full")
        self.assertNotIn("password", run.config)
        self.assertNotIn("hunter2", str(run.as_dict()))
        self.assertEqual(len(run.run_id), 16)
        self.assertEqual(ledger.versions("gvm"), ("22.7",))

    def test_g0634_all_seven_ecosystems(self):
        samples = {
            "npm": {"packages": {"node_modules/a": {"version": "1.0"}}},
            "pypi": [{"name": "a", "version": "1"}],
            "maven": "[INFO] +- g:a:jar:1.0:compile\n",
            "go": "module x\n\nrequire (\n g/b v1.2.3\n)\n",
            "cargo": '[[package]]\nname = "a"\nversion = "1"\n',
            "gem": "GEM\n  specs:\n    rack (2.2.0)\n",
            "nuget": {"dependencies": {"net8.0": {"A": {"type": "Direct", "resolved": "1"}}}},
        }
        self.assertEqual(tuple(samples), ECOSYSTEMS)
        for ecosystem, document in samples.items():
            with self.subTest(ecosystem=ecosystem):
                rows = import_dependency_analysis(document)
                self.assertTrue(rows)
                self.assertEqual({row.ecosystem for row in rows}, {ecosystem})


class RegressionTests(unittest.TestCase):
    def test_g0622_purl_dev_flag_is_development(self):
        decision = classify_scope({"bom-ref": "x", "purl": "pkg:npm/x?dev=true"})
        self.assertEqual(decision.scope, "development")
        self.assertIn("purl:dev=true", decision.evidence)

    def test_g0633_hyphenated_secret_keys_are_dropped(self):
        config = {
            "api-key": "SECRET-ONE",
            "secret-key": "SECRET-TWO",
            "access-key": "SECRET-THREE",
            "private-key": "SECRET-FOUR",
            "session-key": "SECRET-FIVE",
            "connection-string": "SECRET-SIX",
            "auth-token": "SECRET-SEVEN",
            "nested": {"api_key": "SECRET-EIGHT", "depth": 2},
            "profile": "full",
        }
        run = ImportLedger().record(tool="scanner", version="1", config=config,
                                    imported_at="2026-01-01T00:00:00Z")
        self.assertEqual(run.config["profile"], "full")
        self.assertEqual(run.config["nested"], {"depth": 2})
        dump = str(run.as_dict())
        for secret in ("SECRET-ONE", "SECRET-TWO", "SECRET-THREE", "SECRET-FOUR",
                       "SECRET-FIVE", "SECRET-SIX", "SECRET-SEVEN", "SECRET-EIGHT"):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, dump)

    def test_g0634_auto_detection_reaches_every_adapter(self):
        # A bare npm lockfile has no ``dev`` flag: detection must use its shape.
        npm = import_dependency_analysis({"packages": {"node_modules/a": {"version": "1.0"}}})
        self.assertEqual((npm[0].ecosystem, npm[0].name), ("npm", "a"))
        # A Cargo package named ``dev-dep`` is still Cargo, not npm.
        cargo = import_dependency_analysis(
            {"packages": [{"id": "a 1", "name": "dev-dep", "version": "1"}]}
        )
        self.assertEqual((cargo[0].ecosystem, cargo[0].name), ("cargo", "dev-dep"))
        # A go.mod with a single require line is accepted by the adapter.
        go = import_dependency_analysis("module x\n\nrequire g/b v1.2.3\n")
        self.assertEqual((go[0].ecosystem, go[0].name), ("go", "g/b"))


if __name__ == "__main__":
    unittest.main()
