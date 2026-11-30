"""Offline tests for the Git ref and annotated-tag reader (T003).

All fixtures are synthetic dictionaries: no repository is created, no command
is run and no file is written.  The tests exercise HEAD, loose refs,
packed-refs, symbolic chains, annotated tags, reason-coded issues, bounds and
determinism.
"""

import copy
import unittest
import zlib
from unittest.mock import patch

from garbage_intel import git_refs
from garbage_intel.git_model import MAX_BYTES, GitLimitError, GitSource, reason


def oid(char: str) -> str:
    return char * 40


def commit_object() -> bytes:
    body = b"tree " + oid("t").encode() + b"\nauthor A <a@example.org> 1 +0000\n\ncommit\n"
    return b"commit " + str(len(body)).encode() + b"\x00" + body


def tag_object(target: str, *, compressed: bool = True) -> bytes:
    body = (
        b"object "
        + target.encode("ascii")
        + b"\ntype tag\ntag v1\ntagger T <t@example.org> 1 +0000\n\nmessage\n"
    )
    raw = b"tag " + str(len(body)).encode() + b"\x00" + body
    return zlib.compress(raw) if compressed else raw


def source(**overrides):
    data = {
        "root": "/fixture/repo/.git",
        "objects": {},
        "refs": {},
        "packed_refs": None,
        "packs": {},
    }
    data.update(overrides)
    return GitSource(**data)


def by_name(result):
    return {ref.name: ref.as_dict() for ref in git_refs.refs_of(result)}


def codes(result):
    return {reason(item) for item in result.issues}


def has_note(result, code):
    return any(note.startswith(code + ":") for note in result.notes)


def issue_ref(item):
    return item.split(":", 1)[1].strip().split(" [", 1)[0]


class RefResolutionTests(unittest.TestCase):
    def test_head_symbolic_and_loose_ref_keep_provenance(self):
        item = source(
            objects={oid("a"): commit_object()},
            refs={
                "refs/heads/main": oid("a") + "\n",
                "HEAD": "ref: refs/heads/main\n",
            },
        )
        result = git_refs.read_refs(item)
        self.assertTrue(result.valid, result.issues)
        refs = by_name(result)
        self.assertEqual(sorted(refs), ["HEAD", "refs/heads/main"])
        self.assertEqual(refs["HEAD"]["provenance"], "HEAD")
        self.assertEqual(refs["HEAD"]["kind"], "symbolic")
        self.assertEqual(refs["HEAD"]["symbolic_target"], "refs/heads/main")
        self.assertEqual(refs["HEAD"]["chain"], ["HEAD", "refs/heads/main"])
        self.assertEqual(refs["HEAD"]["resolved_oid"], oid("a"))
        self.assertEqual(refs["refs/heads/main"]["provenance"], "loose")
        self.assertEqual(refs["refs/heads/main"]["oid"], oid("a"))
        self.assertEqual(result.totals["heads"], 1)
        self.assertEqual(result.totals["symbolic"], 1)

    def test_detached_head_is_a_direct_head_ref(self):
        item = source(
            objects={oid("b"): commit_object()},
            refs={"HEAD": oid("b")},
        )
        result = git_refs.read_refs(item)
        self.assertTrue(result.valid, result.issues)
        head = by_name(result)["HEAD"]
        self.assertEqual(head["kind"], "direct")
        self.assertEqual(head["provenance"], "HEAD")
        self.assertEqual(head["oid"], oid("b"))
        self.assertEqual(result.totals["head"], 1)

    def test_symbolic_chain_is_followed_with_a_bounded_path(self):
        item = source(
            objects={oid("c"): commit_object()},
            refs={
                "HEAD": "ref: refs/heads/alias",
                "refs/heads/alias": "ref: refs/heads/main",
                "refs/heads/main": oid("c"),
            },
        )
        result = git_refs.read_refs(item)
        self.assertTrue(result.valid, result.issues)
        head = by_name(result)["HEAD"]
        self.assertEqual(head["chain"], ["HEAD", "refs/heads/alias", "refs/heads/main"])
        self.assertEqual(head["resolved_oid"], oid("c"))

    def test_symbolic_cycle_and_depth_are_issues_not_hangs(self):
        cycle = source(
            refs={"HEAD": "ref: refs/heads/a", "refs/heads/a": "ref: HEAD"},
            objects={oid("a"): commit_object()},
        )
        result = git_refs.read_refs(cycle)
        self.assertFalse(result.valid)
        self.assertIn(git_refs.CODE_SYMBOLIC_CYCLE, codes(result))
        long_chain = {"HEAD": "ref: refs/heads/r0"}
        for index in range(git_refs.MAX_SYMBOLIC_HOPS + 1):
            long_chain[f"refs/heads/r{index}"] = f"ref: refs/heads/r{index + 1}"
        result = git_refs.read_refs(source(refs=long_chain, objects={oid("a"): commit_object()}))
        self.assertFalse(result.valid)
        self.assertIn(git_refs.CODE_SYMBOLIC_DEPTH, codes(result))


class PackedRefTests(unittest.TestCase):
    def test_heads_tags_and_remotes_are_read_with_packed_provenance(self):
        packed = (
            "# pack-refs with: peeled fully-peeled sorted \n"
            + oid("1")
            + " refs/heads/main\n"
            + oid("2")
            + " refs/tags/v1\n"
            + oid("3")
            + " refs/remotes/origin/main\n"
        )
        result = git_refs.read_refs(
            source(
                packed_refs=packed,
                objects={
                    oid("1"): commit_object(),
                    oid("2"): commit_object(),
                    oid("3"): commit_object(),
                },
            )
        )
        self.assertTrue(result.valid, result.issues)
        refs = by_name(result)
        self.assertEqual(
            sorted(refs), ["refs/heads/main", "refs/remotes/origin/main", "refs/tags/v1"]
        )
        self.assertEqual({item["provenance"] for item in refs.values()}, {"packed"})
        self.assertEqual(result.totals["remotes"], 1)
        self.assertEqual(result.totals["tags"], 1)
        self.assertEqual(result.totals["packed"], 3)

    def test_packed_peel_hint_is_used_without_object_data(self):
        packed = oid("2") + " refs/tags/v1\n^" + oid("4") + "\n"
        result = git_refs.read_refs(source(packed_refs=packed))
        self.assertTrue(result.valid, result.issues)
        tag = by_name(result)["refs/tags/v1"]
        self.assertEqual(tag["peeled_oid"], oid("4"))
        self.assertEqual(tag["peel_source"], "packed")
        self.assertEqual(tag["resolved_oid"], oid("4"))

    def test_malformed_packed_lines_become_issues(self):
        packed = (
            oid("a")
            + " refs/heads/main\n"
            + "not-an-oid refs/tags/bad\n"
            + oid("b")
            + " refs/heads/..broken\n"
            + "^garbage\n"
        )
        result = git_refs.read_refs(source(packed_refs=packed))
        self.assertFalse(result.valid)
        self.assertEqual(codes(result), {git_refs.CODE_MALFORMED, git_refs.CODE_INVALID_NAME})
        refs = {ref.name: ref for ref in git_refs.refs_of(result)}
        self.assertEqual(sorted(refs), ["refs/heads/main", "refs/tags/bad"])
        self.assertEqual(refs["refs/tags/bad"].kind, "invalid")

    def test_skipped_packed_line_does_not_steal_the_next_peel_hint(self):
        cases = (
            oid("1")
            + " refs/heads/keep\nbad-oid refs/tags/skipped\n^"
            + oid("2")
            + "\n",
            oid("1")
            + " refs/heads/keep\n"
            + oid("3")
            + " refs/heads/bad..name\n^"
            + oid("2")
            + "\n",
        )
        for packed in cases:
            with self.subTest(packed=packed):
                result = git_refs.read_refs(source(packed_refs=packed))
                keep = by_name(result)["refs/heads/keep"]
                self.assertIsNone(keep["peeled_oid"])
                self.assertIsNone(keep["peel_source"])
                self.assertTrue(
                    any("orphan peel" in item for item in result.issues), result.issues
                )


def tag_chain_objects(count):
    """Build `count` chained annotated tags ending at a commit object."""

    objects = {}
    for index in range(count):
        target = oid("f") if index == count - 1 else oid(format(index + 1, "x"))
        objects[oid(format(index, "x"))] = tag_object(target)
    objects[oid("f")] = commit_object()
    return objects


class AnnotatedTagTests(unittest.TestCase):
    def test_annotated_tag_is_dereferenced_without_mutating_input(self):
        item = source(
            objects={oid("1"): tag_object(oid("2")), oid("2"): commit_object()},
            refs={"refs/tags/v1": oid("1")},
        )
        before = copy.deepcopy(item)
        result = git_refs.read_refs(item)
        self.assertEqual(item, before)
        self.assertTrue(result.valid, result.issues)
        tag = by_name(result)["refs/tags/v1"]
        self.assertEqual(tag["oid"], oid("1"))
        self.assertEqual(tag["peeled_oid"], oid("2"))
        self.assertEqual(tag["resolved_oid"], oid("2"))
        self.assertEqual(tag["peel_source"], "object")
        self.assertEqual(result.totals["annotated_tags"], 1)

    def test_uncompressed_and_chained_tags_are_followed(self):
        item = source(
            objects={
                oid("1"): tag_object(oid("2"), compressed=False),
                oid("2"): tag_object(oid("3")),
                oid("3"): commit_object(),
            },
            refs={"refs/tags/chain": oid("1")},
        )
        result = git_refs.read_refs(item)
        self.assertTrue(result.valid, result.issues)
        tag = by_name(result)["refs/tags/chain"]
        self.assertEqual(tag["tag_chain"], [oid("2"), oid("3")])
        self.assertEqual(tag["peeled_oid"], oid("3"))

    def test_exactly_max_tag_depth_peels_and_one_more_is_rejected(self):
        within = git_refs.read_refs(
            source(
                objects=tag_chain_objects(git_refs.MAX_TAG_DEPTH),
                refs={"refs/tags/deep": oid("0")},
            )
        )
        self.assertTrue(within.valid, within.issues)
        record = by_name(within)["refs/tags/deep"]
        self.assertEqual(len(record["tag_chain"]), git_refs.MAX_TAG_DEPTH)
        self.assertEqual(record["peeled_oid"], oid("f"))
        self.assertNotIn(git_refs.CODE_TAG_DEPTH, codes(within))

        beyond = git_refs.read_refs(
            source(
                objects=tag_chain_objects(git_refs.MAX_TAG_DEPTH + 1),
                refs={"refs/tags/deeper": oid("0")},
            )
        )
        self.assertFalse(beyond.valid)
        self.assertIn(git_refs.CODE_TAG_DEPTH, codes(beyond))
        self.assertIsNone(by_name(beyond)["refs/tags/deeper"]["peeled_oid"])

    def test_tag_cycle_and_dangling_target_are_issues(self):
        cycle = source(
            objects={oid("1"): tag_object(oid("2")), oid("2"): tag_object(oid("1"))},
            refs={"refs/tags/loop": oid("1")},
        )
        result = git_refs.read_refs(cycle)
        self.assertIn(git_refs.CODE_TAG_CYCLE, codes(result))
        dangling = source(
            objects={oid("1"): tag_object(oid("9"))},
            refs={"refs/tags/gone": oid("1")},
        )
        result = git_refs.read_refs(dangling)
        self.assertIn(git_refs.CODE_TAG_DANGLING, codes(result))
        self.assertEqual(by_name(result)["refs/tags/gone"]["peeled_oid"], oid("9"))

    def test_malformed_tag_object_is_reported(self):
        item = source(
            objects={oid("1"): zlib.compress(b"tag 5\x00no header")},
            refs={"refs/tags/bad": oid("1")},
        )
        result = git_refs.read_refs(item)
        self.assertIn(git_refs.CODE_TAG_MALFORMED, codes(result))
        self.assertIsNone(by_name(result)["refs/tags/bad"]["peeled_oid"])

    def test_peel_mismatch_with_packed_hint_is_a_note(self):
        packed = oid("1") + " refs/tags/v1\n^" + oid("8") + "\n"
        result = git_refs.read_refs(
            source(
                objects={oid("1"): tag_object(oid("2")), oid("2"): commit_object()},
                packed_refs=packed,
            )
        )
        self.assertTrue(result.valid, result.issues)
        self.assertEqual(by_name(result)["refs/tags/v1"]["peeled_oid"], oid("2"))
        self.assertTrue(has_note(result, git_refs.NOTE_TAG_MISMATCH))


class IssueAndDeterminismTests(unittest.TestCase):
    def test_duplicate_ref_between_loose_and_packed_is_an_issue(self):
        item = source(
            objects={oid("a"): commit_object()},
            refs={"refs/heads/main": oid("a")},
            packed_refs=oid("b") + " refs/heads/main\n",
        )
        before = copy.deepcopy(item)
        result = git_refs.read_refs(item)
        self.assertEqual(item, before)
        self.assertFalse(result.valid)
        self.assertIn(git_refs.CODE_DUPLICATE, codes(result))
        self.assertEqual(by_name(result)["refs/heads/main"]["provenance"], "loose")
        self.assertEqual(by_name(result)["refs/heads/main"]["oid"], oid("a"))
        self.assertEqual(result.totals["duplicates"], 1)

    def test_dangling_object_is_an_issue(self):
        result = git_refs.read_refs(
            source(
                objects={oid("z"): commit_object()},
                refs={"refs/heads/main": oid("d"), "HEAD": "ref: refs/heads/main"},
            )
        )
        self.assertFalse(result.valid)
        self.assertIn(git_refs.CODE_DANGLING, codes(result))
        self.assertEqual(result.totals["dangling"], 1)
        # HEAD inherits the resolved id but does not duplicate the issue.
        dangling_refs = [
            issue_ref(item)
            for item in result.issues
            if reason(item) == git_refs.CODE_DANGLING
        ]
        self.assertEqual(dangling_refs, ["refs/heads/main"])

    def test_malformed_values_are_issues(self):
        result = git_refs.read_refs(
            source(
                refs={
                    "HEAD": oid("a"),
                    "refs/heads/bad": "not-an-object-id",
                    "refs/heads/bad name": oid("a"),
                }
            )
        )
        self.assertFalse(result.valid)
        self.assertEqual(codes(result), {git_refs.CODE_MALFORMED, git_refs.CODE_INVALID_NAME})

    def test_ordering_and_output_are_deterministic_and_input_is_untouched(self):
        values = {
            "HEAD": "ref: refs/heads/main",
            "refs/heads/main": oid("a"),
            "refs/tags/v1": oid("b"),
            "refs/remotes/origin/main": oid("c"),
        }
        first = source(
            objects={
                oid("a"): commit_object(),
                oid("b"): commit_object(),
                oid("c"): commit_object(),
            },
            refs=values,
        )
        second = source(
            objects=dict(reversed(list(first.objects.items()))),
            refs=dict(reversed(list(values.items()))),
        )
        before = copy.deepcopy(second)
        left, right = git_refs.read_refs(first), git_refs.read_refs(second)
        self.assertEqual(second, before)
        self.assertEqual(left.as_dict(), right.as_dict())
        self.assertEqual(
            [ref.name for ref in git_refs.refs_of(left)],
            ["HEAD", "refs/heads/main", "refs/remotes/origin/main", "refs/tags/v1"],
        )
        self.assertEqual(left.issues, sorted(left.issues))
        self.assertEqual(left.notes, sorted(left.notes))

    def test_refs_are_visible_through_as_dict_and_refs_of(self):
        result = git_refs.read_refs(
            source(objects={oid("a"): commit_object()}, refs={"refs/heads/main": oid("a")})
        )
        payload = result.as_dict()
        self.assertEqual([ref["name"] for ref in payload["refs"]], ["refs/heads/main"])
        self.assertEqual([item.name for item in git_refs.refs_of(result)], ["refs/heads/main"])
        self.assertTrue(all(isinstance(item, git_refs.RefRecord) for item in git_refs.refs_of(result)))
        self.assertIsInstance(result, git_refs.RefResult)


class SecurityTests(unittest.TestCase):
    def test_tag_object_inflation_is_bounded(self):
        # ~10 MB of one byte compresses to a few KB: an unbounded
        # zlib.decompress would allocate the whole stream here.
        oversized_body = b"A" * (MAX_BYTES + 128)
        declared_bomb = zlib.compress(
            b"tag " + str(len(oversized_body)).encode() + b"\x00" + oversized_body, 9
        )
        # The header stays under the ceiling, but the stream still expands
        # past it: the hard cap, not the declared-size pre-check, must fire.
        hidden_bomb = zlib.compress(
            b"tag " + str(MAX_BYTES - 1).encode() + b"\x00" + oversized_body, 9
        )
        self.assertLess(len(declared_bomb), 64 * 1024)
        self.assertLess(len(hidden_bomb), 64 * 1024)

        for payload in (declared_bomb, hidden_bomb):
            with self.subTest(payload=len(payload)):
                result = git_refs.read_refs(
                    source(
                        objects={oid("1"): payload},
                        refs={"refs/tags/bomb": oid("1")},
                    )
                )
                self.assertFalse(result.valid)
                self.assertEqual(codes(result), {git_refs.CODE_TAG_INFLATE_LIMIT})
                self.assertIsNone(by_name(result)["refs/tags/bomb"]["peeled_oid"])


class BoundAndTypeTests(unittest.TestCase):
    def test_ref_count_limit_raises_git_limit_error(self):
        with patch.object(git_refs, "MAX_REFS", 2):
            with self.assertRaises(GitLimitError) as context:
                git_refs.read_refs(
                    source(refs={"HEAD": oid("a"), "refs/heads/a": oid("a"), "refs/heads/b": oid("a")})
                )
        self.assertEqual(context.exception.kind, "refs")

    def test_wrong_container_types_raise_type_error_or_value_error(self):
        with self.assertRaises((TypeError, ValueError)):
            git_refs.read_refs(source(packed_refs=17))
        with self.assertRaises((TypeError, ValueError)):
            git_refs.read_refs(source(refs=[]))


if __name__ == "__main__":
    unittest.main()
