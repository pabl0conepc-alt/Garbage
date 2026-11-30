"""Synthetic tests for the shared, offline Git source model (ETAPA 002/T001).

Every fixture is built in memory or under ``tempfile.TemporaryDirectory``;
there is no real repository, no subprocess, no network and no input execution.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import os
import re
import tempfile
import unittest
from dataclasses import fields
from pathlib import Path
from unittest import mock

from garbage_intel import git_model
from garbage_intel.errors import ValidationError as AppValidationError
from garbage_intel.git_model import (
    MAX_BYTES,
    MAX_OBJECTS,
    MAX_REFS,
    GitLimitError,
    GitSource,
    Result,
    ValidationError,
    canonical,
    check_bytes,
    check_counts,
    check_limits,
    coerce_source,
    issue,
    reason,
    source_totals,
    stable_id,
    validate_source,
)


def sample_source(**overrides):
    data = {
        "root": None,
        "objects": {"a" * 40: b"blob 3\x00abc"},
        "refs": {"HEAD": "ref: refs/heads/main"},
        "packed_refs": None,
        "packs": {},
    }
    data.update(overrides)
    return GitSource(**data)


def tree_snapshot(root):
    """Map every regular file under ``root`` to its bytes for write checks."""

    found = {}
    for base, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(base, name)
            if os.path.isfile(path):
                with open(path, "rb") as stream:
                    found[os.path.relpath(path, root)] = stream.read()
    return found


class ContractTests(unittest.TestCase):
    def test_constants_match_the_shared_contract(self):
        self.assertEqual(MAX_OBJECTS, 20_000)
        self.assertEqual(MAX_BYTES, 10_485_760)
        self.assertEqual(MAX_REFS, 5_000)

    def test_dataclass_fields_and_defaults(self):
        self.assertEqual(
            [item.name for item in fields(GitSource)],
            ["root", "objects", "refs", "packed_refs", "packs"],
        )
        self.assertEqual(
            [item.name for item in fields(Result)],
            ["valid", "issues", "notes", "totals"],
        )
        empty = GitSource()
        self.assertIsNone(empty.root)
        self.assertIsNone(empty.packed_refs)
        self.assertEqual((empty.objects, empty.refs, empty.packs), ({}, {}, {}))
        fresh = Result()
        self.assertTrue(fresh.valid)
        self.assertEqual((fresh.issues, fresh.notes, fresh.totals), ([], [], {}))

    def test_no_people_or_username_fields(self):
        names = {item.name.lower() for item in fields(GitSource)}
        names |= {item.name.lower() for item in fields(Result)}
        for forbidden in ("author", "committer", "user", "username", "person", "email"):
            with self.subTest(forbidden=forbidden):
                self.assertFalse(any(forbidden in name for name in names))

    def test_errors_are_value_errors_and_api_compatible(self):
        self.assertTrue(issubclass(ValidationError, ValueError))
        self.assertTrue(issubclass(GitLimitError, ValueError))
        self.assertTrue(issubclass(ValidationError, AppValidationError))
        self.assertTrue(issubclass(GitLimitError, AppValidationError))
        error = GitLimitError("objects", 9, 5, "test")
        self.assertEqual((error.kind, error.value, error.limit), ("objects", 9, 5))
        self.assertEqual(error.code, "GIT_LIMIT_EXCEEDED")
        self.assertIn("9 > 5", str(error))

    def test_module_is_stdlib_offline_and_never_executes_input(self):
        source = inspect.getsource(git_model)
        forbidden = re.compile(
            r"^\s*(?:import|from)\s+(?:subprocess|socket|urllib|requests)\b",
            re.MULTILINE,
        )
        self.assertIsNone(forbidden.search(source))
        for call in ("eval(", "exec(", "os.system(", "Popen("):
            with self.subTest(call=call):
                self.assertNotIn(call, source)


class CoerceTests(unittest.TestCase):
    def test_git_source_input_is_copied_defensively(self):
        original = sample_source()
        snapshot = copy.deepcopy(original)
        coerced = coerce_source(original)
        self.assertIsNot(coerced, original)
        self.assertIsNot(coerced.objects, original.objects)
        self.assertEqual(coerced, original)
        self.assertEqual(original, snapshot)
        coerced.objects["a" * 40] = b"changed"
        coerced.refs["HEAD"] = "changed"
        self.assertEqual(original, snapshot)

    def test_mapping_input_defaults_and_bytes_like_values(self):
        source = coerce_source(
            {
                "objects": {"ab": bytearray(b"one"), "cd": memoryview(b"two")},
                "refs": {"HEAD": "deadbeef"},
            }
        )
        self.assertIsNone(source.root)
        self.assertIsNone(source.packed_refs)
        self.assertEqual(source.objects, {"ab": b"one", "cd": b"two"})
        self.assertEqual(source.refs, {"HEAD": "deadbeef"})
        self.assertEqual(source.packs, {})

    def test_mapping_root_accepts_pathlike_and_empty_string(self):
        source = coerce_source({"root": Path("/tmp/example"), "objects": {}})
        self.assertEqual(source.root, str(Path("/tmp/example")))
        self.assertIsNone(coerce_source({"root": ""}).root)

    def test_mapping_input_is_not_mutated(self):
        data = {
            "root": "note://supplied",
            "objects": {"ab": b"x"},
            "refs": {"HEAD": "abc"},
            "packed_refs": "line\n",
            "packs": {"pack.idx": b"\x00"},
        }
        snapshot = copy.deepcopy(data)
        coerce_source(data)
        self.assertEqual(data, snapshot)

    def test_unknown_fields_are_rejected(self):
        with self.assertRaises(ValidationError) as caught:
            coerce_source({"objects": {}, "author": "nobody"})
        self.assertEqual(reason(str(caught.exception)), "UNKNOWN_FIELD")

    def test_invalid_argument_types_raise_type_error(self):
        bad_sources = (123, b"/tmp", ["objects"], set())
        for value in bad_sources:
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    coerce_source(value)
        bad_fields = (
            {"objects": [1, 2]},
            {"objects": {1: b"x"}},
            {"objects": {"a": "not bytes"}},
            {"refs": {"HEAD": b"bytes"}},
            {"refs": ["HEAD"]},
            {"packed_refs": b"bytes"},
            {"packs": {"p.pack": "text"}},
            {"root": 7},
        )
        for value in bad_fields:
            with self.subTest(fields=value):
                with self.assertRaises(TypeError):
                    coerce_source(value)

    def test_limits_helpers_and_source_bounds(self):
        check_bytes(MAX_BYTES)
        check_counts(MAX_OBJECTS, MAX_REFS, MAX_OBJECTS)
        for size, label in ((MAX_BYTES + 1, "objects"), (-1, "objects")):
            with self.subTest(size=size):
                with self.assertRaises((GitLimitError, ValueError)):
                    check_bytes(size, label)
        with self.assertRaises(GitLimitError):
            check_counts(MAX_OBJECTS + 1, 0)
        with self.assertRaises(GitLimitError):
            check_counts(0, MAX_REFS + 1)
        with self.assertRaises(GitLimitError):
            check_counts(0, 0, MAX_OBJECTS + 1)

    def test_oversized_payload_and_counts_raise_git_limit_error(self):
        cases = (
            {"objects": {"x": b"a" * (MAX_BYTES + 1)}},
            {"packs": {"p.pack": b"a" * (MAX_BYTES + 1)}},
            {"objects": {str(i): b"" for i in range(MAX_OBJECTS + 1)}},
            {"refs": {str(i): "x" for i in range(MAX_REFS + 1)}},
            {"packed_refs": "x" * (MAX_BYTES + 1)},
        )
        for index, data in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaises(GitLimitError):
                    coerce_source(data)
        with self.assertRaises(GitLimitError):
            coerce_source(sample_source(objects={"x": b"a" * (MAX_BYTES + 1)}))

    def test_check_limits_accepts_source_and_mapping(self):
        source = sample_source()
        check_limits(source)
        check_limits({"objects": source.objects, "refs": source.refs})
        with self.assertRaises(TypeError):
            check_limits(42)
        with self.assertRaises(GitLimitError):
            check_limits({"objects": {str(i): b"" for i in range(MAX_OBJECTS + 1)}})


class CanonicalTests(unittest.TestCase):
    def test_canonical_is_space_free_and_sorted(self):
        first = {"z": 1, "a": {"y": 2, "b": [3, 4]}}
        second = {"a": {"b": [3, 4], "y": 2}, "z": 1}
        expected = '{"a":{"b":[3,4],"y":2},"z":1}'
        self.assertEqual(canonical(first), expected)
        self.assertEqual(canonical(second), expected)
        self.assertNotIn(" ", expected)

    def test_stable_id_is_sha256_of_canonical(self):
        first = {"b": [1, 2], "a": {"y": "z", "x": 1}}
        second = {"a": {"x": 1, "y": "z"}, "b": [1, 2]}
        self.assertEqual(stable_id(first), stable_id(second))
        self.assertEqual(
            stable_id(first),
            hashlib.sha256(canonical(first).encode("utf-8")).hexdigest(),
        )
        self.assertEqual(len(stable_id(first)), 64)
        self.assertNotEqual(stable_id(first), stable_id({"a": "different"}))

    def test_bytes_are_hex_tagged_and_bytes_like_values_agree(self):
        expected = canonical({"v": b"\x00\xff"})
        self.assertEqual(canonical({"v": bytearray(b"\x00\xff")}), expected)
        self.assertEqual(canonical({"v": memoryview(b"\x00\xff")}), expected)
        self.assertNotEqual(canonical({"v": "00ff"}), expected)
        self.assertIn("__git_model_bytes__", expected)

    def test_dataclasses_are_canonicalised_by_field_name(self):
        source = sample_source()
        as_mapping = {
            "root": None,
            "objects": {"a" * 40: b"blob 3\x00abc"},
            "refs": {"HEAD": "ref: refs/heads/main"},
            "packed_refs": None,
            "packs": {},
        }
        self.assertEqual(canonical(source), canonical(as_mapping))
        self.assertEqual(stable_id(source), stable_id(as_mapping))
        self.assertEqual(canonical(Result()), canonical(Result()))

    def test_sets_are_order_independent(self):
        self.assertEqual(canonical({"a", "b"}), canonical({"b", "a"}))

    def test_canonical_never_mutates_input(self):
        value = {"z": {"list": [1, 2]}, "a": [{"x": b"y"}]}
        snapshot = copy.deepcopy(value)
        canonical(value)
        stable_id(value)
        self.assertEqual(value, snapshot)

    def test_unsupported_canonical_arguments_fail_closed(self):
        with self.assertRaises(TypeError):
            canonical({1: "value"})
        with self.assertRaises(TypeError):
            canonical(object())
        with self.assertRaises(ValueError):
            canonical({"x": float("nan")})
        cyclic = {"self": None}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            canonical(cyclic)
        deep = current = {}
        for _ in range(git_model.MAX_CANONICAL_DEPTH + 2):
            current["next"] = {}
            current = current["next"]
        with self.assertRaises(GitLimitError):
            canonical(deep)


class FilesystemModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = self.tmp.name
        self.git_dir = os.path.join(self.base, ".git")
        objects = os.path.join(self.git_dir, "objects")
        packs = os.path.join(objects, "pack")
        refs = os.path.join(self.git_dir, "refs", "heads")
        for path in (objects, os.path.join(objects, "aa"), packs, refs):
            os.makedirs(path, exist_ok=True)
        self.oid = "aa" + "b" * 38
        self.loose_path = os.path.join(objects, self.oid[:2], self.oid[2:])
        with open(self.loose_path, "wb") as stream:
            stream.write(b"blob 3\x00abc")
        with open(os.path.join(packs, "pack-test.idx"), "wb") as stream:
            stream.write(b"\xfftOc\x02")
        with open(os.path.join(packs, "pack-test.pack"), "wb") as stream:
            stream.write(b"PACK\x00")
        with open(os.path.join(self.git_dir, "HEAD"), "wb") as stream:
            stream.write(b"ref: refs/heads/main\n")
        with open(os.path.join(refs, "main"), "wb") as stream:
            stream.write((self.oid + "\n").encode("ascii"))
        with open(os.path.join(self.git_dir, "packed-refs"), "wb") as stream:
            stream.write(("# pack-refs with: peeled\n" + self.oid + " refs/tags/v1\n").encode())

    def test_reads_git_dir_read_only(self):
        before = tree_snapshot(self.base)
        source = coerce_source(self.git_dir)
        after = tree_snapshot(self.base)
        self.assertEqual(before, after)
        self.assertEqual(source.root, os.path.realpath(self.git_dir))
        self.assertEqual(source.objects, {self.oid: b"blob 3\x00abc"})
        self.assertEqual(source.refs["HEAD"], "ref: refs/heads/main")
        self.assertEqual(source.refs["refs/heads/main"], self.oid)
        self.assertIn("refs/tags/v1", source.packed_refs)
        self.assertEqual(source.packs["pack/pack-test.idx"], b"\xfftOc\x02")
        self.assertEqual(source.packs["pack/pack-test.pack"], b"PACK\x00")

    def test_pathlike_and_worktree_root(self):
        by_path = coerce_source(Path(self.git_dir))
        self.assertEqual(by_path.objects, coerce_source(self.git_dir).objects)
        from_worktree = coerce_source(self.base)
        self.assertEqual(from_worktree.root, os.path.realpath(self.git_dir))
        self.assertIn(self.oid, from_worktree.objects)

    def test_readonly_permissions_suffice(self):
        paths = []
        for base, dirs, files in os.walk(self.base):
            paths.extend(os.path.join(base, name) for name in dirs + files)
        for path in paths:
            os.chmod(path, 0o555 if os.path.isdir(path) else 0o444)
        try:
            before = tree_snapshot(self.base)
            source = coerce_source(self.git_dir)
            self.assertEqual(before, tree_snapshot(self.base))
            self.assertEqual(source.objects, {self.oid: b"blob 3\x00abc"})
        finally:
            for path in reversed(paths):
                os.chmod(path, 0o755 if os.path.isdir(path) else 0o644)

    def test_symlinks_are_skipped(self):
        target = os.path.join(self.base, "outside.bin")
        with open(target, "wb") as stream:
            stream.write(b"outside")
        link = os.path.join(self.git_dir, "objects", "aa", "c" * 38)
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("symlinks not supported")
        source = coerce_source(self.git_dir)
        self.assertNotIn("aa" + "c" * 38, source.objects)
        self.assertIn(self.oid, source.objects)

    def test_missing_or_non_git_paths_raise_validation_error(self):
        with self.assertRaises(ValidationError):
            coerce_source(os.path.join(self.base, "missing"))
        plain = os.path.join(self.base, "plain")
        os.makedirs(plain, exist_ok=True)
        with self.assertRaises(ValidationError):
            coerce_source(plain)

    def test_filesystem_bounds_fail_closed(self):
        with mock.patch.object(git_model, "MAX_BYTES", 4):
            with self.assertRaises(GitLimitError):
                coerce_source(self.git_dir)
        with mock.patch.object(git_model, "MAX_OBJECTS", 0):
            with self.assertRaises(GitLimitError):
                coerce_source(self.git_dir)
        with mock.patch.object(git_model, "MAX_REFS", 0):
            with self.assertRaises(GitLimitError):
                coerce_source(self.git_dir)


class PointerConfinementTests(unittest.TestCase):
    """A `gitdir:` pointer must not authorise data outside the supplied tree."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.scope = os.path.join(self.base, "scope")
        os.makedirs(self.scope, exist_ok=True)

    def _make_gitdir(self, path):
        """Create a complete minimal Git directory layout under ``path``."""

        oid = "c" * 40
        objects = os.path.join(path, "objects")
        # Loose objects live at objects/<2 hex>/<38 hex>: both levels must
        # exist, otherwise the fixture is not a valid Git directory layout.
        os.makedirs(os.path.join(objects, oid[:2]), exist_ok=True)
        with open(os.path.join(objects, oid[:2], oid[2:]), "wb") as stream:
            stream.write(b"outside-payload")
        refs = os.path.join(path, "refs", "heads")
        os.makedirs(refs, exist_ok=True)
        with open(os.path.join(path, "HEAD"), "w", encoding="ascii") as stream:
            stream.write("ref: refs/heads/main\n")
        return oid

    def _pointer(self, target, name=".git"):
        path = os.path.join(self.scope, name)
        with open(path, "w", encoding="ascii") as stream:
            stream.write("gitdir: " + target + "\n")
        return path

    def _assert_escape(self, root, code="GITDIR_ESCAPE"):
        before = tree_snapshot(self.base)
        with self.assertRaises(ValidationError) as caught:
            coerce_source(root)
        self.assertEqual(reason(str(caught.exception)), code)
        self.assertEqual(before, tree_snapshot(self.base))

    def test_parent_traversal_pointer_is_refused(self):
        outside = os.path.join(self.base, "outside-git")
        oid = self._make_gitdir(outside)
        self._pointer("../outside-git")
        self._assert_escape(self.scope)
        # The escape must also fail when the pointer file itself is supplied.
        self._assert_escape(os.path.join(self.scope, ".git"))
        self.assertIn(oid[2:], os.listdir(os.path.join(outside, "objects", "cc")))

    def test_absolute_pointer_escape_is_refused(self):
        outside = os.path.join(self.base, "outside-git")
        self._make_gitdir(outside)
        self._pointer(outside)
        self._assert_escape(self.scope)
        self._assert_escape(os.path.join(self.scope, ".git"))

    def test_symlinked_gitdir_escape_is_refused(self):
        outside = os.path.join(self.base, "outside-git")
        self._make_gitdir(outside)
        try:
            os.symlink(outside, os.path.join(self.scope, ".git"))
        except OSError:
            self.skipTest("symlinks not supported")
        self._assert_escape(self.scope)

    def test_symlinked_objects_dir_escape_is_refused(self):
        git_dir = os.path.join(self.scope, "case.git")
        os.makedirs(git_dir, exist_ok=True)
        outside_objects = os.path.join(self.base, "outside-objects")
        self._make_gitdir(os.path.dirname(outside_objects))
        os.rename(
            os.path.join(os.path.dirname(outside_objects), "objects"),
            outside_objects,
        )
        try:
            os.symlink(outside_objects, os.path.join(git_dir, "objects"))
        except OSError:
            self.skipTest("symlinks not supported")
        self._assert_escape(git_dir)

    def test_in_scope_pointer_updates_provenance(self):
        git_dir = os.path.join(self.scope, "meta", "git")
        oid = self._make_gitdir(git_dir)
        self._pointer("meta/git")
        source = coerce_source(self.scope)
        self.assertEqual(source.root, os.path.realpath(git_dir))
        self.assertNotEqual(source.root, os.path.realpath(self.scope))
        self.assertIn(oid, source.objects)
        self.assertEqual(source.objects[oid], b"outside-payload")


class ResultTests(unittest.TestCase):
    def test_issue_and_reason_round_trip(self):
        text = issue("E_BAD_OID", "not hex")
        self.assertEqual(text, "E_BAD_OID: not hex")
        self.assertEqual(reason(text), "E_BAD_OID")
        self.assertEqual(reason("free text"), "")
        self.assertEqual(reason(issue("NOTE_ONLY")), "NOTE_ONLY")
        with self.assertRaises(ValueError):
            issue("bad code")
        with self.assertRaises(TypeError):
            issue("GOOD", 7)
        with self.assertRaises(TypeError):
            reason(None)

    def test_as_dict_is_fresh_and_deterministic(self):
        result = Result(
            valid=False,
            issues=[issue("E_BAD", "detail")],
            notes=[issue("N_NOTE", "context")],
            totals={"objects": 1, "nested": {"bytes": 2}},
        )
        expected = {
            "valid": False,
            "issues": ["E_BAD: detail"],
            "notes": ["N_NOTE: context"],
            "totals": {"objects": 1, "nested": {"bytes": 2}},
        }
        self.assertEqual(result.as_dict(), expected)
        self.assertEqual(canonical(result.as_dict()), canonical(expected))
        copy_of_dict = result.as_dict()
        copy_of_dict["issues"].append("new")
        copy_of_dict["totals"]["nested"]["bytes"] = 99
        self.assertEqual(result.as_dict(), expected)

    def test_validate_source_reports_issues_and_totals(self):
        good = validate_source(sample_source(packs={"p.pack": b"abc"}))
        self.assertTrue(good.valid)
        self.assertEqual(good.issues, [])
        self.assertEqual(
            good.totals["objects"], 1
        )
        self.assertEqual(good.totals["packs"], 1)
        self.assertEqual(good.totals["pack_bytes"], 3)
        bad = validate_source({"objects": {}, "extra": 1})
        self.assertFalse(bad.valid)
        self.assertEqual(reason(bad.issues[0]), "UNKNOWN_FIELD")
        with self.assertRaises(TypeError):
            validate_source(7)
        with self.assertRaises(GitLimitError):
            validate_source({"objects": {"x": b"a" * (MAX_BYTES + 1)}})


if __name__ == "__main__":
    unittest.main()
