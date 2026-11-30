"""Offline Git comparison, change detection and structural correlation tests.

Every fixture is hand-crafted in memory: no repository is created, no Git
command is run and no network or filesystem side effect is needed. Commit
bodies intentionally contain author/committer lines to prove that the module
never carries person data into its output.
"""

from __future__ import annotations

import copy
import json
import unittest

from garbage_intel.git_compare import (
    MAX_COMPARE_ENTRIES,
    compare_git_sources,
    correlate_git_records,
    detect_git_changes,
)

OID_A = "a" * 40
OID_B = "b" * 40
OID_C = "c" * 40
OID_D = "d" * 40
OID_E = "e" * 40
OID_F = "f" * 40


def source(objects=None, refs=None, packed_refs=None, packs=None):
    """Build a minimal in-memory source matching the shared contract."""

    return {
        "root": "in-memory",
        "objects": dict(objects or {}),
        "refs": dict(refs or {}),
        "packed_refs": packed_refs,
        "packs": dict(packs or {}),
    }


def commit(tree=OID_B, parents=(), with_identity=True):
    lines = [f"tree {tree}"]
    lines.extend(f"parent {oid}" for oid in parents)
    if with_identity:
        lines.append("author Ana Pessoa <ana@example.com> 1700000000 +0000")
        lines.append("committer Bruno Pessoa <bruno@example.com> 1700000000 +0000")
    lines.extend(["", "synthetic commit message"])
    return ("\n".join(lines) + "\n").encode("utf-8")


def tree(entries):
    parts = []
    for name, oid in entries:
        parts.append(b"100644 " + name.encode("ascii") + b"\x00" + bytes.fromhex(oid))
    return b"".join(parts)


def annotated_tag(target=OID_A):
    return (
        f"object {target}\ntype commit\ntag v1\ntag synthetic <tag@example.com>\n\nrelease\n"
    ).encode("utf-8")


def reasons(items):
    return {item["reason"] for item in items}


def assert_no_people_data(test_case, result):
    """The output may describe structure, but must never carry person data."""

    payload = result.as_dict()
    rendered = json.dumps(payload, ensure_ascii=False)
    for token in (
        "Ana Pessoa",
        "Bruno Pessoa",
        "ana@example.com",
        "bruno@example.com",
        "tag@example.com",
    ):
        test_case.assertNotIn(token, rendered)

    def keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    for key in keys(payload):
        test_case.assertNotIn(str(key).lower(), {"author", "committer", "email", "username"})


def reasons_of(result, category):
    return reasons(
        entry
        for group in result[category].values()
        for entry in group
    )


class CompareSourcesTests(unittest.TestCase):
    def test_reports_added_removed_and_changed_objects(self):
        before = source(objects={OID_A: b"old", OID_B: b"same"})
        after = source(objects={OID_B: b"same", OID_C: b"new"})
        result = compare_git_sources(before, after)
        self.assertTrue(result.valid)
        self.assertEqual(result["summary"]["verdict"], "changed")
        self.assertEqual([entry["key"] for entry in result["objects"]["added"]], [OID_C])
        self.assertEqual([entry["key"] for entry in result["objects"]["removed"]], [OID_A])
        self.assertEqual(result["objects"]["changed"], [])
        self.assertEqual(reasons_of(result, "objects"), {"OBJECT_ADDED", "OBJECT_REMOVED"})
        self.assertEqual(result["totals"]["objects_added"], 1)
        self.assertEqual(result["totals"]["objects_removed"], 1)
        self.assertIsNone(result["objects"]["added"][0]["before"])
        self.assertNotIn('"new"', json.dumps(result.as_dict()))

    def test_reports_changed_object_with_before_and_after_fingerprints(self):
        before = source(objects={OID_A: b"first version"})
        after = source(objects={OID_A: b"second version"})
        result = compare_git_sources(before, after)
        entry = result["objects"]["changed"][0]
        self.assertEqual(entry["reason"], "OBJECT_CHANGED")
        self.assertEqual(entry["key"], OID_A)
        self.assertNotEqual(entry["before"], entry["after"])
        self.assertTrue(entry["before"].startswith("sha256:"))

    def test_merges_packed_refs_with_loose_refs_taking_precedence(self):
        before = source(refs={"refs/heads/main": OID_A})
        after = source(packed_refs=f"{OID_B} refs/heads/main\n{OID_C} refs/tags/v1\n")
        result = compare_git_sources(before, after)
        self.assertEqual([entry["key"] for entry in result["refs"]["changed"]], ["refs/heads/main"])
        self.assertEqual([entry["key"] for entry in result["refs"]["added"]], ["refs/tags/v1"])
        self.assertEqual(reasons_of(result, "refs"), {"REF_CHANGED", "REF_ADDED"})

    def test_compares_packs_by_stable_key(self):
        before = source(packs={"pack-a.pack": b"pack one"})
        after = source(packs={"pack-a.pack": b"pack two", "pack-b.pack": b"pack three"})
        result = compare_git_sources(before, after)
        self.assertEqual([entry["key"] for entry in result["packs"]["changed"]], ["pack-a.pack"])
        self.assertEqual([entry["key"] for entry in result["packs"]["added"]], ["pack-b.pack"])

    def test_identical_sources_are_unchanged(self):
        data = source(objects={OID_A: b"stable"}, refs={"refs/heads/main": OID_A})
        result = compare_git_sources(data, copy.deepcopy(data))
        self.assertEqual(result["summary"]["verdict"], "unchanged")
        self.assertEqual(result["totals"]["entries_reported"], 0)
        self.assertEqual(result.issues, [])

    def test_key_order_does_not_change_output(self):
        first = source(objects={OID_A: b"one", OID_B: b"two"}, refs={"refs/heads/x": OID_A, "refs/heads/y": OID_B})
        second = source(objects={OID_B: b"two", OID_A: b"one"}, refs={"refs/heads/y": OID_B, "refs/heads/x": OID_A})
        self.assertEqual(
            compare_git_sources(first, second).as_dict(),
            compare_git_sources(second, first).as_dict(),
        )

    def test_repeated_runs_are_deterministic(self):
        before = source(objects={OID_A: b"one", OID_C: b"three"})
        after = source(objects={OID_B: b"two", OID_C: b"four"})
        self.assertEqual(
            compare_git_sources(before, after).as_dict(),
            compare_git_sources(before, after).as_dict(),
        )

    def test_inputs_are_never_mutated(self):
        before = source(objects={OID_A: b"one"}, refs={"refs/heads/main": OID_A}, packs={"p": b"x"})
        after = source(objects={OID_A: b"two"}, refs={"refs/heads/main": OID_B})
        before_copy, after_copy = copy.deepcopy(before), copy.deepcopy(after)
        compare_git_sources(before, after)
        detect_git_changes(before, after)
        correlate_git_records(before)
        self.assertEqual(before, before_copy)
        self.assertEqual(after, after_copy)

    def test_entry_cap_keeps_output_bounded_with_full_totals(self):
        before = source()
        after = source(objects={f"{index:040x}": b"x" for index in range(1, 8)})
        result = compare_git_sources(before, after, max_entries=3)
        self.assertEqual(len(result["objects"]["added"]), 3)
        self.assertEqual(result["totals"]["objects_added"], 7)
        self.assertIn("COMPARE_TRUNCATED", reasons(result.issues))

    def test_malformed_values_raise_and_bad_content_becomes_issues(self):
        # Wrong *types* fail closed in the shared coercion layer.
        with self.assertRaises(TypeError):
            compare_git_sources(source(objects={OID_A: "not bytes"}), source())
        with self.assertRaises(TypeError):
            compare_git_sources(source(refs={"refs/heads/x": 7}), source())
        with self.assertRaises(TypeError):
            compare_git_sources(source(objects={7: b"bad key"}), source())
        # Malformed *content* inside valid types is reported, not raised.
        result = compare_git_sources(source(), source(packed_refs="garbage\n"))
        self.assertFalse(result.valid)
        self.assertIn("PACKED_REF_INVALID", reasons(result.issues))

    def test_bad_types_and_options_raise(self):
        good = source()
        for bad in (None, 7, b"bytes", ["objects"]):
            with self.assertRaises((TypeError, ValueError)):
                compare_git_sources(bad, good)
        with self.assertRaises(TypeError):
            compare_git_sources(good, good, max_entries=True)
        with self.assertRaises(ValueError):
            compare_git_sources(good, good, max_entries=0)
        with self.assertRaises((TypeError, ValueError)):
            compare_git_sources(good, good, max_entries=MAX_COMPARE_ENTRIES + 1)

    def test_result_has_result_shaped_surface(self):
        result = compare_git_sources(source(), source())
        self.assertIsInstance(result.valid, bool)
        self.assertIsInstance(result.issues, list)
        self.assertIsInstance(result.notes, list)
        self.assertIsInstance(result.totals, dict)
        self.assertIsInstance(result.as_dict(), dict)
        self.assertIn("no author", " ".join(result.notes))


class DetectChangesTests(unittest.TestCase):
    def test_flat_before_after_verdicts_with_reasons(self):
        before = source(objects={OID_A: b"one", OID_B: b"same"}, refs={"refs/heads/main": OID_A})
        after = source(
            objects={OID_B: b"same", OID_C: b"new"},
            refs={"refs/heads/main": OID_B, "refs/tags/v1": OID_C},
        )
        result = detect_git_changes(before, after)
        self.assertTrue(result.valid)
        self.assertEqual(result["verdicts"]["overall"], "changed")
        self.assertEqual(result["verdicts"]["packs"], "unchanged")
        by_key = {(item["category"], item["key"]): item for item in result["changes"]}
        self.assertEqual(by_key[("object", OID_A)]["verdict"], "removed")
        self.assertEqual(by_key[("object", OID_A)]["reason"], "OBJECT_REMOVED")
        self.assertIsNotNone(by_key[("object", OID_A)]["before"])
        self.assertIsNone(by_key[("object", OID_A)]["after"])
        self.assertEqual(by_key[("object", OID_C)]["verdict"], "added")
        self.assertEqual(by_key[("ref", "refs/heads/main")]["reason"], "REF_CHANGED")
        self.assertEqual(by_key[("object", OID_B)]["reason"], "OBJECT_UNCHANGED")

    def test_changed_verdicts_are_reported_before_unchanged_ones(self):
        before = source(objects={f"{index:040x}": b"same" for index in range(1, 6)}, refs={"refs/heads/main": OID_A})
        after = source(objects={f"{index:040x}": b"same" for index in range(1, 6)}, refs={"refs/heads/main": OID_B})
        result = detect_git_changes(before, after, max_entries=2)
        self.assertEqual([item["verdict"] for item in result["changes"]], ["changed", "unchanged"])
        self.assertEqual([item["reason"] for item in result["changes"]], ["REF_CHANGED", "OBJECT_UNCHANGED"])
        self.assertEqual(result["totals"]["unchanged"], 5)
        self.assertEqual(result["totals"]["verdicts_truncated"], 4)
        self.assertIn("DETECTION_TRUNCATED", reasons(result.issues))

    def test_verdict_totals_use_full_data_even_when_output_is_capped(self):
        before = source(objects={OID_A: b"x"})
        after = source(objects={OID_B: b"y", OID_C: b"z"})
        result = detect_git_changes(before, after, max_entries=1)
        self.assertEqual(result["totals"]["added"], 2)
        self.assertEqual(result["totals"]["removed"], 1)
        self.assertEqual(result["verdicts"]["objects"], "changed")

    def test_identical_snapshots_have_unchanged_verdicts(self):
        data = source(objects={OID_A: b"x"}, refs={"refs/heads/main": OID_A})
        result = detect_git_changes(data, copy.deepcopy(data))
        self.assertEqual(result["verdicts"]["overall"], "unchanged")
        self.assertEqual({item["verdict"] for item in result["changes"]}, {"unchanged"})

    def test_detect_does_not_guess_identities(self):
        before = source(objects={OID_A: commit()})
        after = source(objects={OID_A: commit(with_identity=False)})
        result = detect_git_changes(before, after)
        assert_no_people_data(self, result)
        self.assertTrue(any("no author" in note for note in result.notes))

    def test_detect_rejects_bad_types(self):
        with self.assertRaises(TypeError):
            detect_git_changes(source(), None)
        with self.assertRaises(TypeError):
            detect_git_changes(source(), source(), max_entries="2")


class CorrelateRecordsTests(unittest.TestCase):
    def test_links_refs_to_objects_and_commits_with_provenance(self):
        data = source(
            objects={OID_A: commit(OID_B), OID_B: tree([]), OID_C: b"tagged blob"},
            refs={"refs/heads/main": OID_A},
            packed_refs=f"{OID_C} refs/tags/v1\n",
        )
        result = correlate_git_records(data)
        self.assertTrue(result.valid)
        links = result["links"]
        ref_object = next(item for item in links if item["kind"] == "ref_to_object" and item["to"] == f"object:{OID_A}")
        ref_commit = next(item for item in links if item["kind"] == "ref_to_commit")
        self.assertEqual(ref_object["field"], "ref.target")
        self.assertEqual(ref_object["provenance"]["storage"], "loose")
        self.assertEqual(ref_object["provenance"]["key"], "refs/heads/main")
        self.assertEqual(ref_object["reason"], "REF_TARGET_PRESENT")
        self.assertEqual(ref_commit["from"], "refs:refs/heads/main")
        self.assertEqual(ref_commit["field"], "ref.target.commit")
        tagged = next(item for item in links if item["provenance"]["key"] == "refs/tags/v1")
        self.assertEqual(tagged["provenance"]["storage"], "packed-refs")
        self.assertEqual(tagged["reason"], "REF_TARGET_PRESENT")
        self.assertEqual(result.issues, [])

    def test_loose_ref_overrides_packed_ref_of_same_name(self):
        data = source(
            objects={OID_B: commit(OID_C)},
            refs={"refs/heads/main": OID_B},
            packed_refs=f"{OID_A} refs/heads/main\n",
        )
        result = correlate_git_records(data)
        target = {item["to"] for item in result["links"] if item["kind"] == "ref_to_object"}
        self.assertEqual(target, {f"object:{OID_B}"})
        storage = [item["provenance"]["storage"] for item in result["links"] if item["kind"] == "ref_to_object"]
        self.assertEqual(storage, ["loose"])

    def test_links_commit_to_tree_and_parents(self):
        data = source(
            objects={
                OID_A: commit(OID_B, parents=(OID_C, OID_D)),
                OID_B: tree([]),
                OID_C: commit(OID_E),
                OID_E: b"present blob",
            }
        )
        result = correlate_git_records(data)
        links = result["links"]
        tree_link = next(item for item in links if item["kind"] == "commit_to_tree")
        self.assertEqual(tree_link["field"], "commit.tree")
        self.assertEqual(tree_link["to"], f"object:{OID_B}")
        parents = sorted(
            (item for item in links if item["kind"] == "commit_to_parent"),
            key=lambda item: item["field"],
        )
        self.assertEqual([item["field"] for item in parents], ["commit.parent[0]", "commit.parent[1]"])
        self.assertEqual(parents[0]["reason"], "COMMIT_PARENT_PRESENT")
        self.assertEqual(parents[1]["reason"], "COMMIT_PARENT_MISSING")
        self.assertIn("COMMIT_PARENT_MISSING", reasons(result.issues))
        self.assertEqual(result["totals"]["dangling"], 1)

    def test_links_tag_and_tree_entries(self):
        data = source(
            objects={
                OID_A: commit(OID_B),
                OID_B: tree([("app.py", OID_C), ("blob.bin", OID_E)]),
                OID_D: annotated_tag(OID_A),
                OID_E: b"file contents",
            }
        )
        result = correlate_git_records(data)
        links = result["links"]
        tag_link = next(item for item in links if item["kind"] == "tag_to_object")
        self.assertEqual(tag_link["field"], "tag.object")
        self.assertEqual(tag_link["to"], f"object:{OID_A}")
        entries = sorted(
            (item for item in links if item["kind"] == "tree_to_entry"),
            key=lambda item: item["field"],
        )
        self.assertEqual([item["field"] for item in entries], ["tree.entry[0]", "tree.entry[1]"])
        self.assertEqual(entries[0]["to"], f"object:{OID_C}")
        self.assertEqual(entries[0]["reason"], "TREE_ENTRY_MISSING")
        self.assertEqual(entries[1]["to"], f"object:{OID_E}")
        self.assertEqual(entries[1]["reason"], "TREE_ENTRY_PRESENT")

    def test_provenance_is_per_field(self):
        data = source(objects={OID_A: commit(OID_B), OID_B: tree([])}, refs={"refs/heads/main": OID_A})
        result = correlate_git_records(data)
        for link in result["links"]:
            self.assertIn("field", link)
            self.assertEqual(link["field"], link["provenance"]["field"])
            self.assertIn(link["provenance"]["source"], ("refs", "objects"))
            self.assertTrue(link["provenance"]["key"])
        fields = result["totals"]["links_by_field"]
        self.assertEqual(fields["ref.target"], 1)
        self.assertEqual(fields["commit.tree"], 1)

    def test_never_carries_people_data(self):
        data = source(
            objects={
                OID_A: commit(OID_B, parents=(OID_C,)),
                OID_D: annotated_tag(OID_A),
            },
            refs={"refs/heads/main": OID_A},
        )
        assert_no_people_data(self, correlate_git_records(data))

    def test_dangling_ref_is_an_issue_not_a_guessed_identity(self):
        data = source(refs={"refs/heads/missing": OID_A})
        result = correlate_git_records(data)
        self.assertFalse(result.valid)
        issue = next(item for item in result.issues if item["reason"] == "REF_TARGET_MISSING")
        self.assertEqual(issue["field"], "refs/heads/missing")
        assert_no_people_data(self, result)

    def test_malformed_object_bodies_produce_issues_without_raising(self):
        data = source(
            objects={
                OID_A: b"tree not-an-oid\n\nmessage\n",
                OID_B: b"object not-an-oid\ntype commit\ntag v1\n\nrelease\n",
                OID_C: b"99999 name\x00" + bytes.fromhex(OID_D),
                OID_E: b"1 2 3 file\x00" + bytes.fromhex(OID_D),
                OID_F: b"100644 name\x00short",
            }
        )
        result = correlate_git_records(data)
        self.assertFalse(result.valid)
        self.assertTrue(
            {"COMMIT_OID_INVALID", "TAG_OID_INVALID", "TREE_ENTRY_INVALID", "TREE_ENTRY_TRUNCATED"}
            <= reasons(result.issues)
        )

    def test_links_are_bounded(self):
        entries = [(f"f{index}", OID_C) for index in range(10)]
        data = source(objects={OID_B: tree(entries), OID_C: b"blob"})
        result = correlate_git_records(data, max_links=3)
        self.assertEqual(len(result["links"]), 3)
        self.assertEqual(result["totals"]["links_total"], 10)
        self.assertEqual(result["totals"]["links_truncated"], 7)
        self.assertIn("CORRELATION_TRUNCATED", reasons(result.issues))

    def test_correlation_is_deterministic_and_read_only(self):
        data = source(
            objects={OID_A: commit(OID_B, parents=(OID_C,)), OID_B: tree([])},
            refs={"refs/heads/main": OID_A},
        )
        original = copy.deepcopy(data)
        first = correlate_git_records(data)
        second = correlate_git_records(data)
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual(data, original)
        self.assertTrue(any("causal" in note.lower() for note in first.notes))

    def test_cyclic_commit_graph_stays_bounded(self):
        data = source(
            objects={
                OID_A: commit(OID_B, parents=(OID_C,)),
                OID_B: tree([]),
                OID_C: commit(OID_B, parents=(OID_A,)),
            }
        )
        result = correlate_git_records(data)
        self.assertEqual(result["totals"]["links"], len(result["links"]))
        self.assertEqual(
            sum(1 for item in result["links"] if item["kind"] == "commit_to_parent"), 2
        )

    def test_bad_types_raise(self):
        with self.assertRaises(TypeError):
            correlate_git_records(None)
        with self.assertRaises(TypeError):
            correlate_git_records(source(), max_links="10")
        with self.assertRaises(ValueError):
            correlate_git_records(source(), max_links=0)


if __name__ == "__main__":
    unittest.main()
