"""Synthetic tests for the shared, offline CTI bundle model (ETAPA 004/T001).

Every fixture is built in memory or under ``tempfile.TemporaryDirectory``;
there is no network, no subprocess, no live CTI platform and no input execution.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import re
import tempfile
import unittest
from dataclasses import dataclass, fields
from pathlib import Path
from unittest import mock

from garbage_intel import cti_bundle_model
from garbage_intel.cti_bundle_model import (
    MAX_BYTES,
    MAX_NESTING,
    MAX_OBJECTS,
    CtiBundle,
    CtiLimitError,
    Result,
    ValidationError,
    bundle_totals,
    canonical,
    check_bytes,
    check_counts,
    check_limits,
    coerce_bundle,
    issue,
    reason,
    stable_id,
    validate_bundle,
)
from garbage_intel.errors import ValidationError as AppValidationError


def sample_bundle(**overrides):
    data = {
        "source": "operator-export",
        "objects": [{"type": "indicator", "id": "indicator--1", "pattern": "[ipv4-addr:value = '1.2.3.4']"}],
        "collections": {"taxii-collection": [{"type": "malware", "id": "malware--1"}]},
        "declared_digests": {"bundle.json": "a" * 64},
    }
    data.update(overrides)
    return CtiBundle(**data)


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
        self.assertEqual(MAX_NESTING, 32)

    def test_dataclass_fields_and_defaults(self):
        self.assertEqual(
            [item.name for item in fields(CtiBundle)],
            ["source", "objects", "collections", "declared_digests"],
        )
        self.assertEqual(
            [item.name for item in fields(Result)],
            ["valid", "issues", "notes", "totals"],
        )
        empty = CtiBundle()
        self.assertIsNone(empty.source)
        self.assertEqual((empty.objects, empty.collections, empty.declared_digests), ([], {}, {}))
        fresh = Result()
        self.assertTrue(fresh.valid)
        self.assertEqual((fresh.issues, fresh.notes, fresh.totals), ([], [], {}))

    def test_no_people_or_username_fields(self):
        names = {item.name.lower() for item in fields(CtiBundle)}
        names |= {item.name.lower() for item in fields(Result)}
        for forbidden in ("author", "owner", "user", "username", "person", "email", "creator"):
            with self.subTest(forbidden=forbidden):
                self.assertFalse(any(forbidden in name for name in names))

    def test_errors_are_value_errors_and_api_compatible(self):
        self.assertTrue(issubclass(ValidationError, ValueError))
        self.assertTrue(issubclass(CtiLimitError, ValueError))
        self.assertTrue(issubclass(ValidationError, AppValidationError))
        self.assertTrue(issubclass(CtiLimitError, AppValidationError))
        error = CtiLimitError("objects", 9, 5, "test")
        self.assertEqual((error.kind, error.value, error.limit), ("objects", 9, 5))
        self.assertEqual(error.code, "CTI_LIMIT_EXCEEDED")
        self.assertIn("9 > 5", str(error))

    def test_module_is_stdlib_offline_and_never_executes_input(self):
        source = inspect.getsource(cti_bundle_model)
        forbidden = re.compile(
            r"^\s*(?:import|from)\s+(?:subprocess|socket|urllib|requests)\b",
            re.MULTILINE,
        )
        self.assertIsNone(forbidden.search(source))
        for call in ("eval(", "exec(", "os.system(", "Popen("):
            with self.subTest(call=call):
                self.assertNotIn(call, source)


class CoerceTests(unittest.TestCase):
    def test_bundle_input_is_copied_defensively(self):
        original = sample_bundle()
        snapshot = copy.deepcopy(original)
        coerced = coerce_bundle(original)
        self.assertIsNot(coerced, original)
        self.assertIsNot(coerced.objects, original.objects)
        self.assertIsNot(coerced.collections, original.collections)
        self.assertEqual(coerced, original)
        self.assertEqual(original, snapshot)
        coerced.objects[0]["pattern"] = "changed"
        coerced.collections["taxii-collection"][0]["id"] = "changed"
        coerced.declared_digests["bundle.json"] = "changed"
        self.assertEqual(original, snapshot)

    def test_mapping_input_defaults_and_nested_values(self):
        bundle = coerce_bundle(
            {
                "objects": [
                    {"list": [1, {"z": 2, "a": 3}], "bytes": bytearray(b"\x00\xff")}
                ],
                "collections": {"c": ({"id": "x"},)},
            }
        )
        self.assertIsNone(bundle.source)
        self.assertEqual(bundle.objects[0]["list"], [1, {"z": 2, "a": 3}])
        self.assertEqual(bundle.objects[0]["bytes"], b"\x00\xff")
        self.assertEqual(bundle.collections, {"c": [{"id": "x"}]})
        self.assertEqual(bundle.declared_digests, {})

    def test_mapping_input_is_not_mutated(self):
        data = {
            "source": "note://supplied",
            "objects": [{"id": "a", "nested": {"k": [1, 2]}}],
            "collections": {"c": [{"id": "b"}]},
            "declared_digests": {"x": "0" * 64},
        }
        snapshot = copy.deepcopy(data)
        coerce_bundle(data)
        self.assertEqual(data, snapshot)

    def test_person_fields_are_withheld_recursively(self):
        source = {
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--1",
                    "author": "alice",
                    " author ": "bob",
                    "auth\u200bor": "carol",
                    "firstName": "dave",
                    "created_by_ref": "identity--1",
                    "nested": {
                        "owner": "erin",
                        "e-mail": "frank@example.com",
                        "keep": 1,
                    },
                    "list": [{"user name": "grace"}, {"value": "ok"}],
                }
            ]
        }
        snapshot = copy.deepcopy(source)

        bundle = coerce_bundle(source)

        self.assertEqual(source, snapshot)
        emitted = json.dumps(bundle.objects, sort_keys=True, ensure_ascii=False)
        for secret in ("alice", "bob", "carol", "dave", "erin", "frank@example.com", "grace"):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, emitted)
        self.assertIn("keep", emitted)
        self.assertIn("identity--1", emitted)
        self.assertEqual(bundle.objects[0]["nested"], {"keep": 1})
        self.assertEqual(bundle.objects[0]["list"], [{}, {"value": "ok"}])

    def test_stix_observable_keys_survive_the_person_filter(self):
        bundle = coerce_bundle(
            {
                "objects": [
                    {
                        "observable": {
                            "user-account": {"username": "alice"},
                            "email-addr": {"value": "a@example.com"},
                        }
                    }
                ]
            }
        )
        self.assertEqual(
            bundle.objects[0]["observable"],
            {"user-account": {}, "email-addr": {"value": "a@example.com"}},
        )

    def test_collection_names_count_toward_byte_budget(self):
        with mock.patch.object(cti_bundle_model, "MAX_BYTES", 4):
            with self.assertRaises(CtiLimitError) as caught:
                coerce_bundle({"collections": {"abcdef": []}})
        self.assertEqual(caught.exception.kind, "bytes")

    def test_json_text_and_bytes_are_accepted(self):
        payload = {
            "source": "json-export",
            "objects": [{"id": "a"}],
            "collections": {},
            "declared_digests": {},
        }
        text = json.dumps(payload)
        by_text = coerce_bundle(text)
        by_bytes = coerce_bundle(text.encode("utf-8"))
        by_bytearray = coerce_bundle(bytearray(text.encode("utf-8")))
        self.assertEqual(by_text, by_bytes)
        self.assertEqual(by_text, by_bytearray)
        self.assertEqual(by_text.objects, [{"id": "a"}])
        self.assertEqual(coerce_bundle("[]").objects, [])

    def test_unknown_fields_are_rejected_with_stable_code(self):
        with self.assertRaises(ValidationError) as caught:
            coerce_bundle({"objects": [], "author": "nobody"})
        self.assertEqual(reason(str(caught.exception)), "UNKNOWN_FIELD")

    def test_invalid_argument_types_raise_type_error(self):
        for value in (123, [{"id": "a"}], set(), 4.5):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    coerce_bundle(value)

    def test_invalid_field_types_raise_type_error(self):
        bad_fields = (
            {"objects": {}},
            {"objects": [1, 2]},
            {"objects": ["text"]},
            {"objects": [{1: "bad key"}]},
            {"collections": []},
            {"collections": {"c": {}}},
            {"collections": {"c": [7]}},
            {"collections": {7: []}},
            {"declared_digests": []},
            {"declared_digests": {"a": 1}},
            {"source": 7},
        )
        for value in bad_fields:
            with self.subTest(fields=value):
                with self.assertRaises(TypeError):
                    coerce_bundle(value)

    def test_malformed_json_uses_stable_reason_codes(self):
        with self.assertRaises(ValidationError) as caught:
            coerce_bundle("{not json")
        self.assertEqual(reason(str(caught.exception)), "INVALID_JSON")
        with self.assertRaises(ValidationError) as caught:
            coerce_bundle("42")
        self.assertEqual(reason(str(caught.exception)), "NOT_OBJECT")

    def test_bounds_helpers_and_bundle_bounds(self):
        check_bytes(MAX_BYTES)
        check_counts(MAX_OBJECTS, MAX_OBJECTS, MAX_OBJECTS)
        for size, label in ((MAX_BYTES + 1, "objects"), (-1, "objects")):
            with self.subTest(size=size):
                with self.assertRaises((CtiLimitError, ValueError)):
                    check_bytes(size, label)
        with self.assertRaises(CtiLimitError):
            check_counts(MAX_OBJECTS + 1, 0)
        with self.assertRaises(CtiLimitError):
            check_counts(0, MAX_OBJECTS + 1)
        with self.assertRaises(CtiLimitError):
            check_counts(0, 0, MAX_OBJECTS + 1)
        with self.assertRaises(TypeError):
            check_bytes("10")
        with self.assertRaises(TypeError):
            check_counts(1.5)

    def test_oversized_payload_and_counts_raise_cti_limit_error(self):
        text = "x" * (MAX_BYTES + 1)
        with self.assertRaises(CtiLimitError):
            coerce_bundle(text)
        with self.assertRaises(CtiLimitError):
            coerce_bundle(text.encode("utf-8"))
        with self.assertRaises(CtiLimitError):
            coerce_bundle({"objects": [{"blob": "x" * (MAX_BYTES + 1)}]})
        with self.assertRaises(CtiLimitError):
            coerce_bundle({"objects": [{} for _ in range(MAX_OBJECTS + 1)]})
        with self.assertRaises(CtiLimitError):
            coerce_bundle({"collections": {str(i): [] for i in range(MAX_OBJECTS + 1)}})

    def test_deeply_nested_bundle_raises_cti_limit_error(self):
        nested = {"k": {}}
        cursor = nested
        for _ in range(MAX_NESTING + 2):
            cursor["k"] = {}
            cursor = cursor["k"]
        with self.assertRaises(CtiLimitError):
            coerce_bundle({"objects": [nested]})
        with self.assertRaises(CtiLimitError):
            canonical(nested)

    def test_check_limits_accepts_bundle_and_mapping(self):
        bundle = sample_bundle()
        check_limits(bundle)
        check_limits(
            {"objects": bundle.objects, "collections": bundle.collections}
        )
        with self.assertRaises(TypeError):
            check_limits(42)
        with self.assertRaises(TypeError):
            check_limits({"objects": [7]})
        with self.assertRaises(CtiLimitError):
            check_limits({"objects": [{} for _ in range(MAX_OBJECTS + 1)]})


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
        self.assertIn("__cti_bundle_model_bytes__", expected)

    def test_dataclasses_are_canonicalised_by_field_name(self):
        as_mapping = {
            "source": "operator-export",
            "objects": [{"id": "indicator--1"}],
            "collections": {"c": [{"id": "malware--1"}]},
            "declared_digests": {"x": "a" * 64},
        }
        bundle = CtiBundle(**as_mapping)
        self.assertEqual(canonical(bundle), canonical(as_mapping))
        self.assertEqual(stable_id(bundle), stable_id(as_mapping))
        self.assertEqual(canonical(Result()), canonical(Result()))

    def test_sets_are_order_independent(self):
        self.assertEqual(canonical({"a", "b"}), canonical({"b", "a"}))

    def test_reserved_tag_keys_cannot_forge_bytes_or_sets(self):
        self.assertNotEqual(
            canonical({"v": b"\x00\xff"}),
            canonical({"v": {"__cti_bundle_model_bytes__": "00ff"}}),
        )
        self.assertNotEqual(
            stable_id({"v": b"\x00\xff"}),
            stable_id({"v": {"__cti_bundle_model_bytes__": "00ff"}}),
        )
        self.assertNotEqual(
            canonical({"v": {"a", "b"}}),
            canonical({"v": {"__cti_bundle_model_set__": ['"a"', '"b"']}}),
        )
        # The escaping is injective, so escaped keys stay distinct too.
        self.assertNotEqual(canonical({"~k": 1}), canonical({"~~k": 1}))

    def test_dataclass_cycle_is_a_value_error(self):
        @dataclass
        class Node:
            next: object = None

        node = Node()
        node.next = node
        with self.assertRaises(ValueError) as caught:
            canonical(node)
        self.assertNotIsInstance(caught.exception, CtiLimitError)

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


class FilesystemModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = self.tmp.name
        self.bundle_path = os.path.join(self.base, "bundle.json")
        payload = {
            "source": "file-export",
            "objects": [{"type": "indicator", "id": "indicator--2"}],
            "collections": {},
            "declared_digests": {"bundle.json": "b" * 64},
        }
        with open(self.bundle_path, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)

    def test_reads_json_file_read_only(self):
        before = tree_snapshot(self.base)
        bundle = coerce_bundle(self.bundle_path)
        after = tree_snapshot(self.base)
        self.assertEqual(before, after)
        self.assertEqual(bundle.source, "file-export")
        self.assertEqual(bundle.objects, [{"type": "indicator", "id": "indicator--2"}])
        self.assertEqual(bundle.declared_digests, {"bundle.json": "b" * 64})

    def test_pathlike_and_readonly_permissions_suffice(self):
        by_path = coerce_bundle(Path(self.bundle_path))
        self.assertEqual(by_path, coerce_bundle(self.bundle_path))
        os.chmod(self.bundle_path, 0o444)
        try:
            before = tree_snapshot(self.base)
            bundle = coerce_bundle(Path(self.bundle_path))
            self.assertEqual(before, tree_snapshot(self.base))
            self.assertEqual(bundle.objects[0]["id"], "indicator--2")
        finally:
            os.chmod(self.bundle_path, 0o644)

    def test_directory_mode_creates_collections(self):
        directory = os.path.join(self.base, "exports")
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "taxii-a.json"), "w", encoding="utf-8") as stream:
            json.dump([{"type": "malware", "id": "malware--1"}], stream)
        with open(os.path.join(directory, "notes.txt"), "w", encoding="utf-8") as stream:
            stream.write("ignored")
        before = tree_snapshot(self.base)
        bundle = coerce_bundle(directory)
        self.assertEqual(before, tree_snapshot(self.base))
        self.assertEqual(bundle.collections["taxii-a"], [{"type": "malware", "id": "malware--1"}])
        self.assertTrue(bundle.source)

    def test_missing_file_and_non_json_path_raise_validation_error(self):
        missing = os.path.join(self.base, "missing.json")
        with self.assertRaises(ValidationError) as caught:
            coerce_bundle(missing)
        self.assertEqual(reason(str(caught.exception)), "BUNDLE_NOT_FOUND")
        with self.assertRaises(ValidationError):
            coerce_bundle(Path(missing))

    def test_filesystem_bounds_fail_closed(self):
        with mock.patch.object(cti_bundle_model, "MAX_BYTES", 4):
            with self.assertRaises(CtiLimitError):
                coerce_bundle(self.bundle_path)
        with mock.patch.object(cti_bundle_model, "MAX_OBJECTS", 0):
            with self.assertRaises(CtiLimitError):
                coerce_bundle({"objects": [{"id": "x"}]})


class ResultTests(unittest.TestCase):
    def test_issue_and_reason_round_trip(self):
        text = issue("E_OBJECT_DIGEST", "mismatch")
        self.assertEqual(text, "E_OBJECT_DIGEST: mismatch")
        self.assertEqual(reason(text), "E_OBJECT_DIGEST")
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

    def test_bundle_totals_and_validate_bundle(self):
        good = validate_bundle(sample_bundle())
        self.assertTrue(good.valid)
        self.assertEqual(good.issues, [])
        totals = bundle_totals(sample_bundle())
        self.assertEqual(totals["objects"], 1)
        self.assertEqual(totals["collections"], 1)
        self.assertEqual(totals["collection_objects"], 1)
        self.assertEqual(totals["total_objects"], 2)
        self.assertEqual(totals["declared_digests"], 1)
        self.assertIn("total_bytes", totals)

    def test_bundle_totals_counts_utf8_digest_bytes(self):
        totals = bundle_totals({"declared_digests": {"\u00e9": "\u00e9"}})
        self.assertEqual(totals["total_bytes"], 4)

    def test_validate_bundle_reports_issues_and_preserves_fail_closed(self):
        bad = validate_bundle({"objects": [], "extra": 1})
        self.assertFalse(bad.valid)
        self.assertEqual(reason(bad.issues[0]), "UNKNOWN_FIELD")
        with self.assertRaises(TypeError):
            validate_bundle(7)
        with self.assertRaises(CtiLimitError):
            validate_bundle({"objects": [{"blob": "x" * (MAX_BYTES + 1)}]})


if __name__ == "__main__":
    unittest.main()
