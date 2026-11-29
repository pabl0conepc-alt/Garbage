"""Synthetic tests for catalogue interval G-0618..G-0634 (area 13).

Everything here is built in memory: no scanner, package manager, database,
network endpoint or credential is used. Only ``tests.test_w3_13b`` is run by
this wave.
"""

import copy
import inspect
import socket
import unittest
from unittest.mock import patch

from garbage_intel import vuln_lifecycle as vl
from garbage_intel.errors import ValidationError
from garbage_intel.vuln_lifecycle import (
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
    coverage_gaps,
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
    scope_report,
    summarize_timelines,
    version_range_key,
    vulnerability_age,
)


class TestG0618Backports(unittest.TestCase):
    def test_version_alone_never_proves_backport(self):
        self.assertEqual(vl.classify_fix("2.0.0"), "version-only")
        self.assertEqual(vl.classify_fix(""), "unknown")
        advisories = [{"id": "GHSA-1", "package": "lib", "patched_versions": ["2.0.0"],
                       "first_patched_version": "2.0.0", "installed_version": "1.0.0"}]
        self.assertEqual(detect_backports(advisories), ())

    def test_explicit_markers_are_detected(self):
        for text in ("Backported to 1.2.3", "cherry-pick of upstream commit",
                     "fix from stable branch", "retroport de la correction"):
            with self.subTest(text=text):
                self.assertEqual(classify_fix(text), "backport")
        self.assertEqual(classify_fix("upgraded to 2.0"), "upgrade")
        self.assertEqual(classify_fix("patch applied"), "patch")

    def test_backports_from_advisory_and_external_fix_records(self):
        advisories = [
            {"id": "GHSA-A", "package": "lib", "first_patched_version": "3.0.0",
             "fix": {"version": "1.9.9", "evidence": "backport to 1.9.9", "source": "changelog"}},
            {"id": "GHSA-B", "package": "other", "evidence": "cherry-pick of upstream fix"},
        ]
        found = detect_backports(advisories, fixes=[
            {"package": "third", "advisory": "GHSA-C", "version": "0.4",
             "evidence": "backported fix", "source": "vendor note"},
        ])
        self.assertEqual(len(found), 3)
        self.assertEqual(found[0].advisory, "GHSA-A")
        self.assertEqual(found[0].version, "1.9.9")
        self.assertEqual(found[0].source, "changelog")
        self.assertEqual(found[2].package, "third")

    def test_backport_evidence_keeps_identity(self):
        evidence = record_fix_evidence(
            FixEvidenceStore(), package="lib", advisory="GHSA-X", version="1.2.3",
            evidence="cherry-picked fix", source="debian changelog", marker="abcd1234",
        )
        self.assertEqual(
            (evidence.package, evidence.advisory, evidence.version, evidence.kind),
            ("lib", "GHSA-X", "1.2.3", "backport"),
        )
        self.assertEqual(evidence.marker, "abcd1234")


class TestG0619FixEvidenceStore(unittest.TestCase):
    def test_index_by_package_and_advisory(self):
        store = FixEvidenceStore()
        first = record_fix_evidence(store, package="lib", advisory="GHSA-1",
                                    evidence="backport", version="1.0")
        second = record_fix_evidence(store, package="lib", advisory="GHSA-2",
                                     evidence="upgrade", version="2.0")
        record_fix_evidence(store, package="other", advisory="GHSA-1", evidence="patch")
        self.assertEqual(len(store), 3)
        self.assertEqual(store.get("lib", "GHSA-1"), (first,))
        self.assertEqual(len(store.for_package("lib")), 2)
        self.assertEqual(len(store.for_advisory("ghsa-1")), 2)
        self.assertEqual(len(store.all()), 3)

    def test_store_requires_identity_and_copies_input(self):
        store = FixEvidenceStore()
        with self.assertRaises(ValidationError):
            store.add({"package": "lib", "version": "1.0"})
        raw = {"package": "lib", "advisory": "GHSA-1", "evidence": "backport"}
        store.add(raw)
        raw["package"] = "mutated"
        self.assertEqual(store.all()[0].package, "lib")


class TestG0620DependencyMap(unittest.TestCase):
    def test_links_asset_component_cve_advisory_and_fix(self):
        store = FixEvidenceStore()
        fix = record_fix_evidence(store, package="lib", advisory="GHSA-1",
                                  version="1.2.4", evidence="backport")
        graph = build_dependency_map(
            [{"id": "host-a", "components": [{"name": "lib", "version": "1.2.3"}]}],
            components=[{"asset": "host-a", "name": "lib", "version": "1.2.3",
                         "cves": ["CVE-2024-1"], "advisories": ["GHSA-1"]}],
            findings=[{"asset": "host-a", "component": "lib", "cve": "CVE-2024-1",
                       "advisory": "GHSA-1"}],
            advisories=[{"id": "GHSA-1", "cve": "CVE-2024-1", "package": "lib"}],
            fixes=[fix],
        )
        kinds = {node.kind for node in graph.nodes}
        self.assertEqual(kinds, {"asset", "component", "cve", "advisory", "fix"})
        relations = {edge.relation for edge in graph.edges}
        self.assertIn("contains", relations)
        self.assertIn("reports", relations)
        self.assertIn("mapped_to", relations)
        self.assertIn("fixed_by", relations)
        path = graph.paths(("asset", "host-a"), ("fix", "lib|ghsa-1|1.2.4"))
        self.assertTrue(path)
        self.assertEqual(path[0][0], ("asset", "host-a"))
        self.assertEqual(path[0][-1][0], "fix")

    def test_cycles_are_bounded_and_edges_deduplicated(self):
        graph = build_dependency_map(
            [], components=[
                {"name": "a", "parent": "b"},
                {"name": "b", "parent": "a"},
                {"name": "a", "parent": "b"},
            ],
        )
        self.assertLessEqual(len(graph.edges), vl.MAX_ITEMS)
        self.assertEqual(len(graph.edges), len({(e.source, e.target, e.relation) for e in graph.edges}))
        self.assertEqual(graph.paths(("component", "a"), ("component", "missing")), ())


class TestG0621Reachability(unittest.TestCase):
    DOC = {
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {"bom-ref": "app", "name": "app"},
            {"bom-ref": "lib", "name": "lib", "parent_bom_ref": "app"},
            {"bom-ref": "dev", "name": "dev", "parent_bom_ref": "app"},
        ],
    }

    def test_only_components_on_a_dependency_path_are_reachable(self):
        report = analyze_reachability(self.DOC, [
            {"component": "lib", "cve": "CVE-1"},
            {"component": "dev", "cve": "CVE-2"},
            {"component": "ghost", "cve": "CVE-3"},
        ])
        self.assertEqual({item.component for item in report.reachable}, {"lib", "dev"})
        self.assertEqual(report.unreachable, ())
        self.assertEqual(report.missing_components, ("ghost",))
        self.assertEqual(
            next(item for item in report.reachable if item.component == "lib").path,
            ("app", "lib"),
        )

    def test_cyclonedx_dependencies_direction(self):
        document = {
            "components": [{"bom-ref": name, "name": name}
                           for name in ("root", "mid", "leaf", "orphan", "hidden")],
            "dependencies": [
                {"ref": "root", "dependsOn": ["mid"]},
                {"ref": "mid", "dependsOn": ["leaf"]},
                {"ref": "missing-root", "dependsOn": ["hidden"]},
            ],
        }
        report = analyze_reachability(document, [
            {"component": "leaf", "advisory": "GHSA-9"},
            {"component": "orphan", "advisory": "GHSA-10"},
            {"component": "hidden", "advisory": "GHSA-11"},
        ])
        by_component = {item.component: item for item in report.reachable}
        self.assertEqual(by_component["leaf"].path, ("root", "mid", "leaf"))
        self.assertEqual(by_component["orphan"].path, ("orphan",))
        self.assertEqual([item.component for item in report.unreachable], ["hidden"])

    def test_cycles_do_not_hang(self):
        document = {
            "components": [{"bom-ref": "a", "name": "a"}, {"bom-ref": "b", "name": "b"}],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["a"]}],
        }
        report = analyze_reachability(document, [{"component": "b", "cve": "CVE-1"}])
        # A cycle without a documented root has no entry path: no hang and no
        # fabricated reachability.
        self.assertEqual(report.reachable, ())
        self.assertEqual([item.component for item in report.unreachable], ["b"])


class TestG0622Scopes(unittest.TestCase):
    def test_explicit_scopes_from_different_formats(self):
        cases = [
            ({"bom-ref": "a", "scope": "required"}, "production"),
            ({"bom-ref": "b", "scope": "provided"}, "build"),
            ({"bom-ref": "c", "scope": "test"}, "test"),
            ({"bom-ref": "d", "dev": True}, "development"),
            ({"bom-ref": "e", "purl": "pkg:npm/x?scope=dev"}, "development"),
            ({"bom-ref": "f", "properties": [{"name": "classifier", "value": "tests"}]}, "test"),
            ({"bom-ref": "g", "source_group": "buildDependencies"}, "build"),
        ]
        for component, expected in cases:
            with self.subTest(component=component):
                decision = classify_scope(component)
                self.assertEqual(decision.scope, expected)
                self.assertEqual(decision.confidence, "explicit")
                self.assertTrue(decision.evidence)

    def test_unknown_without_evidence(self):
        decision = classify_scope({"bom-ref": "weird-test-utils", "name": "test-helper"})
        self.assertEqual(decision.scope, "unknown")
        self.assertEqual(decision.evidence, "")
        document = {"components": [{"bom-ref": "a", "name": "a"}, {"bom-ref": "b", "dev": True}]}
        self.assertEqual(set(scope_report(document)), {"a", "b"})


class TestG0623Grouping(unittest.TestCase):
    def test_duplicates_grouped_by_rule_asset_component_range(self):
        findings = [
            {"rule": "R1", "asset": "host-a", "component": "lib", "version": "1.2", "raw_ref": "s:1"},
            {"rule": "R1", "asset": "host-a", "component": "lib", "version": "1.2", "raw_ref": "s:2", "severity": "high"},
            {"rule": "R1", "asset": "host-b", "component": "lib", "version": "1.2", "raw_ref": "s:3"},
            {"rule": "R1", "asset": "host-a", "component": "lib", "version": "1.3", "raw_ref": "s:4"},
        ]
        groups = group_findings(findings)
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(group.count, 2)
        self.assertEqual(group.fingerprint, "R1|host-a|lib|=1.2")
        self.assertEqual(group.raw_refs, ("s:1", "s:2"))
        self.assertEqual(group.severities, ("high",))
        self.assertEqual(len(group_findings(findings, include_singles=True)), 3)

    def test_version_range_normalization(self):
        self.assertEqual(version_range_key("1.2.3"), "=1.2.3")
        self.assertEqual(version_range_key({"min": "1.0", "max": "2.0"}), ">=1.0,<2.0")
        self.assertEqual(version_range_key({"gte": "1.0", "lte": "2.0"}), ">=1.0,<=2.0")
        self.assertEqual(version_range_key(("1.0", "2.0")), ">=1.0,<2.0")
        self.assertEqual(version_range_key(">=1.0, <2.0"), ">=1.0,<2.0")


class TestG0624TriageQueue(unittest.TestCase):
    def test_decision_history_and_state(self):
        queue = TriageQueue()
        queue.enqueue("F1", severity="high", at="2026-01-01T00:00:00Z")
        queue.decide("F1", "accepted", reason="risco conhecido", actor="equipe-seg",
                     at="2026-01-02T00:00:00Z")
        queue.decide("F1", "reopened", reason="versão regressiva", at="2026-01-03T00:00:00Z")
        self.assertEqual(queue.states(), {"F1": "reopened"})
        history = queue.history("F1")
        self.assertEqual([item.decision for item in history], ["accepted", "reopened"])
        self.assertEqual(history[0].reason, "risco conhecido")
        self.assertEqual(history[0].actor, "equipe-seg")
        self.assertEqual(history[1].at, "2026-01-03T00:00:00+00:00")
        self.assertEqual(queue.items()[0].priority, "high")

    def test_justification_and_known_decision_required(self):
        queue = TriageQueue()
        with self.assertRaises(ValidationError):
            queue.decide("F1", "accepted", reason="ok")
        queue.enqueue("F1")
        with self.assertRaises(ValidationError):
            queue.decide("F1", "accepted", reason="")
        with self.assertRaises(ValidationError):
            queue.decide("F1", "whatever", reason="ok")
        self.assertEqual(queue.states()["F1"], "needs_review")
        first = queue.enqueue("F1", at="2026-01-01T00:00:00Z")
        second = queue.enqueue("F1", at="2026-01-05T00:00:00Z")
        self.assertEqual(first.enqueued_at, second.enqueued_at)
        self.assertEqual(len(queue), 1)


class TestG0625Exceptions(unittest.TestCase):
    def test_grant_validates_identity_and_dates(self):
        registry = ExceptionRegistry()
        with self.assertRaises(ValidationError):
            registry.grant("F1", owner="", reason="x", expires_on="2026-01-01")
        with self.assertRaises(ValidationError):
            registry.grant("F1", owner="sec", reason="", expires_on="2026-01-01")
        with self.assertRaises(ValidationError):
            registry.grant("F1", owner="sec", reason="ok", expires_on="not-a-date")
        with self.assertRaises(ValidationError):
            registry.grant("F1", owner="sec", reason="ok", expires_on="2025-01-01",
                           granted_on="2026-01-01")
        item = registry.grant("F1", owner="sec", reason="manutenção", expires_on="2026-01-01",
                              granted_on="2025-12-01")
        self.assertEqual(item.expires_on, "2026-01-01")
        self.assertEqual(len(registry.exceptions("F1")), 1)

    def test_active_and_expired_partition(self):
        registry = ExceptionRegistry()
        registry.grant("F1", owner="sec", reason="a", expires_on="2026-01-01")
        registry.grant("F2", owner="sec", reason="b", expires_on="2027-01-01")
        self.assertEqual([item.finding_id for item in registry.expired("2026-06-01")], ["F1"])
        self.assertEqual([item.finding_id for item in registry.active("2026-06-01")], ["F2"])


class TestG0626ReviewFlags(unittest.TestCase):
    def test_flags_only_expired_exceptions_of_reviewed_findings(self):
        registry = ExceptionRegistry()
        registry.grant("F1", owner="sec", reason="a", expires_on="2026-01-01")
        registry.grant("F2", owner="sec", reason="b", expires_on="2027-01-01")
        flags = flags_for_case_review(registry, ["F1", "F2"], "2026-01-11")
        self.assertEqual(len(flags), 1)
        self.assertEqual(flags[0].finding_id, "F1")
        self.assertEqual(flags[0].label, "EXPIRED")
        self.assertEqual(flags[0].level, "critical")
        self.assertEqual(flags[0].days_overdue, 10)
        self.assertIn("2026-01-01", flags[0].message)
        self.assertEqual(flags_for_case_review(registry, ["F2"], "2026-01-11"), ())


class TestG0627Age(unittest.TestCase):
    def test_age_from_first_documented_observation(self):
        self.assertEqual(vulnerability_age("2025-01-01", reference="2026-01-01"), 365)
        self.assertIsNone(vulnerability_age("2027-01-01", reference="2026-01-01"))
        self.assertIsNone(vulnerability_age("", reference="2026-01-01"))
        self.assertIsNone(vulnerability_age({"first_seen": "bad"}, reference="2026-01-01"))
        entries = age_report([
            {"id": "old", "first_seen": "2025-01-01"},
            {"id": "new", "first_seen": "2025-12-15"},
            {"id": "undated"},
        ], reference="2026-01-01")
        self.assertEqual([item.bucket for item in entries], ["365d+", "0-30d", "unknown"])
        self.assertEqual(entries[0].age_days, 365)


class TestG0628Timeline(unittest.TestCase):
    def test_all_intervals_measured(self):
        timeline = lifecycle_timeline({
            "id": "F1",
            "detected_at": "2026-01-01T00:00:00Z",
            "accepted_at": "2026-01-02T00:00:00Z",
            "fixed_at": "2026-01-04T00:00:00Z",
            "verified_at": "2026-01-05T00:00:00Z",
        })
        self.assertEqual(timeline.warnings, ())
        self.assertEqual(timeline.durations["detection_to_acceptance"], 86400)
        self.assertEqual(timeline.durations["acceptance_to_fix"], 172800)
        self.assertEqual(timeline.durations["fix_to_verification"], 86400)
        self.assertEqual(timeline.durations["detection_to_verification"], 345600)
        summary = summarize_timelines([timeline])
        self.assertEqual(summary["detection_to_verification"]["median_seconds"], 345600)
        self.assertEqual(summary["fix_to_verification"]["count"], 1)

    def test_missing_and_out_of_order_stages(self):
        partial = lifecycle_timeline({"id": "F2", "detected_at": "2026-01-01", "fixed_at": "2026-01-03"})
        self.assertIn("missing:accepted", partial.warnings)
        self.assertIsNone(partial.durations["acceptance_to_fix"])
        self.assertEqual(partial.durations["detection_to_verification"], None)
        inverted = lifecycle_timeline({"id": "F3", "detected_at": "2026-01-03", "accepted_at": "2026-01-01"})
        self.assertIn("out_of_order:detection_to_acceptance", inverted.warnings)
        self.assertIsNone(inverted.durations["detection_to_acceptance"])


class TestG0629Recurring(unittest.TestCase):
    def test_grouped_by_package_and_family(self):
        findings = [
            {"package": "lib", "id": "A", "asset": "a", "first_seen": "2026-01-01", "last_seen": "2026-03-01"},
            {"package": "lib", "id": "B", "asset": "b", "first_seen": "2025-12-01", "last_seen": "2026-02-01"},
            {"package": "other", "family": "api", "id": "C", "asset": "a"},
            {"package": "other", "family": "api", "id": "D", "asset": "c"},
        ]
        entries = recurring_report(findings, families={"lib": "web"})
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].package, "lib")
        self.assertEqual(entries[0].family, "web")
        self.assertEqual(entries[0].occurrences, 2)
        self.assertEqual(entries[0].distinct_findings, 2)
        self.assertEqual(entries[0].assets, ("a", "b"))
        self.assertEqual(entries[0].first_seen, "2025-12-01")
        self.assertEqual(entries[1].family, "api")
        self.assertEqual(recurring_report(findings, min_occurrences=3), ())
        with self.assertRaises(ValidationError):
            recurring_report(findings, min_occurrences=1)


class TestG0630Reappearance(unittest.TestCase):
    OBS = [
        {"finding_id": "F", "component": "lib", "version": "1.0", "status": "open", "observed_on": "2026-01-01"},
        {"finding_id": "F", "component": "lib", "version": "1.1", "status": "fixed", "observed_on": "2026-02-01"},
        {"finding_id": "F", "component": "lib", "version": "1.2", "status": "open", "observed_on": "2026-03-01"},
    ]

    def test_reappears_after_version_change(self):
        found = reappearing_findings(self.OBS)
        self.assertEqual(len(found), 1)
        item = found[0]
        self.assertEqual((item.first_version, item.absent_version, item.reappeared_version), ("1.0", "1.1", "1.2"))
        self.assertEqual((item.first_seen, item.absent_on, item.reappeared_on),
                         ("2026-01-01", "2026-02-01", "2026-03-01"))

    def test_no_reappearance_without_change_or_absence(self):
        same_version = [dict(row) for row in self.OBS]
        same_version[2]["version"] = "1.0"
        self.assertEqual(reappearing_findings(same_version), ())
        self.assertEqual(len(reappearing_findings(same_version, require_version_change=False)), 1)
        continuous = [self.OBS[0], self.OBS[2]]
        self.assertEqual(reappearing_findings(continuous), ())


class TestG0631Comparison(unittest.TestCase):
    def test_added_removed_and_explanations(self):
        previous = [
            {"id": "F", "severity": "medium", "evidence": "old"},
            {"id": "G", "severity": "low"},
        ]
        current = [
            {"id": "F", "severity": "high", "evidence": "new"},
            {"id": "H", "severity": "info"},
        ]
        result = compare_scans(previous, current)
        self.assertEqual((result.previous_count, result.current_count), (2, 2))
        self.assertEqual([item.state for item in result.added], ["added"])
        self.assertEqual([item.state for item in result.removed], ["removed"])
        states = {item.state for item in result.changes}
        self.assertIn("severity_aumentou", states)
        self.assertIn("evidence_changed", states)
        self.assertTrue(all(item.explanation for item in result.changes))
        self.assertEqual(result.unchanged, ())

    def test_stable_finding_is_unchanged(self):
        finding = {"tool": "gvm", "id": "F", "target": "host:443", "severity": "high", "evidence": "same"}
        result = compare_scans([finding], [copy.deepcopy(finding)])
        self.assertEqual(result.unchanged, ("gvm|f|host:443|",))
        self.assertEqual(result.changes, ())


class TestG0632Coverage(unittest.TestCase):
    def test_missing_and_stale_assets(self):
        inventory = [
            {"id": "https://Host-A.example:443/"},
            {"id": "host-b"},
            {"id": "host-c"},
        ]
        scanned = [
            {"asset": "host-a.example", "scanned_at": "2026-01-20T00:00:00Z", "tool": "gvm"},
            {"asset": "host-b", "scanned_at": "2026-01-01T00:00:00Z", "tool": "nessus"},
        ]
        report = coverage_report(inventory, scanned=scanned, reference="2026-01-25T00:00:00Z",
                                 stale_after_days=7)
        self.assertEqual((report["total"], report["covered"]), (3, 1))
        self.assertEqual(report["missing"], 1)
        self.assertEqual(report["stale"], 1)
        self.assertEqual([(gap.asset, gap.reason) for gap in report["gaps"]],
                         [("host-b", "stale"), ("host-c", "no_scan")])
        gaps = coverage_gaps(inventory, scanned=scanned, reference="2026-01-25T00:00:00Z")
        self.assertEqual([gap.reason for gap in gaps], ["no_scan"])
        with self.assertRaises(ValidationError):
            coverage_report(inventory, scanned=scanned, stale_after_days=0)


class TestG0633ImportLedger(unittest.TestCase):
    def test_version_and_safe_configuration_recorded(self):
        ledger = ImportLedger()
        config = {
            "profile": "full",
            "password": "hunter2",
            "token": "ghp_" + "a" * 20,
            "nested": {"api_key": "secret", "depth": 2},
            "lists": ["bearer abcdefgh1234", "plain"],
        }
        run = record_import(ledger, tool="gvm", version="22.7", config=config,
                            findings=[1, 2, 3], imported_at="2026-01-01T00:00:00Z",
                            source="export.gmp")
        self.assertEqual(run.version, "22.7")
        self.assertEqual(run.finding_count, 3)
        self.assertEqual(run.config["profile"], "full")
        self.assertNotIn("password", run.config)
        self.assertNotIn("api_key", run.config["nested"])
        self.assertEqual(run.config["lists"][0], "[REDACTED]")
        self.assertNotIn("hunter2", str(run.as_dict()))
        self.assertEqual(len(run.run_id), 16)
        self.assertEqual(ledger.versions("gvm"), ("22.7",))
        self.assertEqual(ledger.latest("gvm"), run)
        self.assertIsNone(ledger.latest("missing"))

    def test_ledger_requires_tool_and_is_deterministic(self):
        ledger = ImportLedger()
        with self.assertRaises(ValidationError):
            ledger.record(tool="")
        first = ledger.record(tool="sarif", version="1", config={"a": 1},
                              imported_at="2026-01-01T00:00:00Z")
        other = ImportLedger().record(tool="sarif", version="1", config={"a": 1},
                                      imported_at="2026-01-01T00:00:00Z")
        self.assertEqual(first.run_id, other.run_id)


class TestG0634DependencyImport(unittest.TestCase):
    def test_npm_lockfile_and_tree(self):
        records = import_dependency_analysis({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/left": {"version": "1.0"},
                "node_modules/left/node_modules/right": {"version": "2.0", "dev": True},
            },
        })
        self.assertEqual([(r.name, r.parent) for r in records], [("left", ""), ("right", "left")])
        self.assertEqual(records[1].scope, "development")
        tree = import_dependency_analysis({
            "name": "app",
            "dependencies": {"express": {"version": "4.0", "requires": {"cookie": "0.5"}}},
        })
        self.assertEqual([(r.name, r.version) for r in tree], [("express", "4.0")])

    def test_pypi_json_and_pipdeptree(self):
        simple = import_dependency_analysis([{"name": "requests", "version": "2.31"}])
        self.assertEqual((simple[0].ecosystem, simple[0].name), ("pypi", "requests"))
        tree = import_dependency_analysis([{
            "package": {"key": "flask", "version": "3.0"},
            "dependencies": [{"key": "werkzeug", "installed_version": "3.0"}],
        }])
        self.assertEqual([(r.name, r.parent) for r in tree], [("flask", ""), ("werkzeug", "flask")])

    def test_maven_tree_text(self):
        text = (
            "[INFO] +- org.example:lib:jar:1.2.3:compile\n"
            "[INFO] |  \\- org.example:inner:jar:0.9:test\n"
            "[INFO] \\- org.example:dev:jar:2.0:provided\n"
            "[INFO] +- org.example:dup:jar:1.0:compile (omitted for duplicate)\n"
        )
        records = import_dependency_analysis(text)
        self.assertEqual([r.name for r in records],
                         ["org.example:lib", "org.example:inner", "org.example:dev"])
        self.assertEqual([r.scope for r in records], ["production", "test", "build"])
        self.assertEqual(records[1].parent, "org.example:lib")

    def test_go_mod_and_go_list_json(self):
        from_mod = import_dependency_analysis("module example.com/app\n\nrequire (\n github.com/a/b v1.2.3\n)\n")
        self.assertEqual((from_mod[0].ecosystem, from_mod[0].name, from_mod[0].version),
                         ("go", "github.com/a/b", "v1.2.3"))
        from_json = import_dependency_analysis(
            '{"Path":"github.com/a/b","Version":"v1.0.0"}\n{"Path":"github.com/c/d","Version":"v2.0.0","Indirect":true}\n'
        )
        self.assertEqual([r.name for r in from_json], ["github.com/a/b", "github.com/c/d"])

    def test_cargo_lock_and_metadata(self):
        lock = import_dependency_analysis('[[package]]\nname = "serde"\nversion = "1.0"\n\n[[package]]\nname = "tokio"\nversion = "2.0"\n')
        self.assertEqual([(r.name, r.version) for r in lock], [("serde", "1.0"), ("tokio", "2.0")])
        metadata = import_dependency_analysis({
            "packages": [{"id": "a 1.0", "name": "a", "version": "1.0"},
                         {"id": "b 2.0", "name": "b", "version": "2.0"}],
            "resolve": {"nodes": [{"id": "a 1.0", "deps": [{"pkg": "b 2.0"}]}]},
        })
        self.assertEqual(metadata[1].parent, "a 1.0")

    def test_gemfile_lock_and_nuget_lock(self):
        gems = import_dependency_analysis("GEM\n  remote: https://example.invalid\n  specs:\n    rack (2.2.0)\n    rake (13.0)\n")
        self.assertEqual([(r.name, r.version) for r in gems], [("rack", "2.2.0"), ("rake", "13.0")])
        nuget = import_dependency_analysis({"dependencies": {
            "net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"},
                       "System.Text": {"type": "Transitive", "resolved": "4.0"}},
        }})
        self.assertEqual([r.scope for r in nuget], ["production", "unknown"])
        self.assertEqual(nuget[0].version, "13.0.1")

    def test_auto_detection_and_unsupported_format(self):
        self.assertEqual(import_dependency_analysis([{"name": "x", "version": "1"}])[0].ecosystem, "pypi")
        self.assertEqual(import_dependency_analysis({"Path": "x", "Version": "1"})[0].ecosystem, "go")
        with self.assertRaises(ValidationError):
            import_dependency_analysis([{"name": "x"}], ecosystem="fortran")
        with self.assertRaises(ValidationError):
            import_dependency_analysis(object())


class TestOfflineAndAdditive(unittest.TestCase):
    def test_no_network_calls_are_needed(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("network access attempted")
        with patch.object(socket, "socket", forbidden), patch.object(socket, "create_connection", forbidden):
            report = analyze_reachability(
                {"components": [{"bom-ref": "a", "name": "a"}]},
                [{"component": "a", "cve": "CVE-1"}],
            )
            self.assertEqual(len(report.reachable), 1)
            self.assertEqual(len(import_dependency_analysis([{"name": "x", "version": "1"}])), 1)

    def test_module_source_has_no_io_or_public_api_imports(self):
        source = inspect.getsource(vl)
        for forbidden in ("import socket", "import sqlite3", "import requests",
                          "from .db", "from .api", "from .web", "open("):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def test_records_are_dict_like_and_copied(self):
        fix = record_fix_evidence(FixEvidenceStore(), package="lib", advisory="GHSA-1", evidence="backport")
        self.assertEqual(fix["package"], "lib")
        self.assertEqual(fix.get("missing", "fallback"), "fallback")
        with self.assertRaises(KeyError):
            fix["missing"]
        raw = fix.as_dict()
        raw["package"] = "mutated"
        self.assertEqual(fix.package, "lib")


if __name__ == "__main__":
    unittest.main()
