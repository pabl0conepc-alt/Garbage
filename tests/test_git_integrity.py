"""Offline tests for Git schema validation and tamper-evidence verification.

The shared modules ``git_model.py``, ``git_objects.py`` and ``git_refs.py`` are
owned by other packages of ETAPA 002. When they are not yet on disk, this test
module installs a small, contract-faithful ``git_model`` stub in memory so the
integrity verbs can be exercised now; once the real module exists it is used
unchanged. No file outside this test is modified.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import types
import unittest
import zlib
from dataclasses import dataclass, field
from pathlib import Path


def _install_git_model_stub() -> None:
    """Provide the shared contract in memory only when it is absent on disk."""
    try:
        import garbage_intel.git_model  # noqa: F401

        return
    except ImportError:
        pass

    import garbage_intel

    module = types.ModuleType("garbage_intel.git_model")

    class ValidationError(ValueError):
        pass

    class GitLimitError(ValueError):
        pass

    MAX_OBJECTS = 20000
    MAX_BYTES = 10485760
    MAX_REFS = 5000

    @dataclass
    class GitSource:
        root: str | None = None
        objects: dict = field(default_factory=dict)
        refs: dict = field(default_factory=dict)
        packed_refs: str | None = None
        packs: dict = field(default_factory=dict)

    @dataclass
    class Result:
        valid: bool
        issues: list
        notes: list
        totals: dict

        def as_dict(self):
            return {
                "valid": self.valid,
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
            }

    def canonical(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"))

    def stable_id(obj):
        return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()

    def coerce_source(source):
        if isinstance(source, GitSource):
            return source
        if isinstance(source, dict):
            objects = source.get("objects", {})
            refs = source.get("refs", {})
            if isinstance(objects, dict) and len(objects) > MAX_OBJECTS:
                raise GitLimitError("object_count_exceeded")
            if isinstance(refs, dict) and len(refs) > MAX_REFS:
                raise GitLimitError("ref_count_exceeded")
            return GitSource(
                root=source.get("root"),
                objects=objects,
                refs=refs,
                packed_refs=source.get("packed_refs"),
                packs=source.get("packs", {}),
            )
        if isinstance(source, (str, os.PathLike)):
            root = Path(source)
            if not root.exists():
                raise ValidationError("path_missing")
            if not root.is_dir():
                raise ValidationError("not_a_directory")
            return GitSource(root=str(root))
        raise TypeError("source must be a GitSource, mapping or path")

    module.__dict__.update(
        {
            "ValidationError": ValidationError,
            "GitLimitError": GitLimitError,
            "GitSource": GitSource,
            "Result": Result,
            "MAX_OBJECTS": MAX_OBJECTS,
            "MAX_BYTES": MAX_BYTES,
            "MAX_REFS": MAX_REFS,
            "canonical": canonical,
            "stable_id": stable_id,
            "coerce_source": coerce_source,
        }
    )
    sys.modules["garbage_intel.git_model"] = module
    garbage_intel.git_model = module  # type: ignore[attr-defined]


_install_git_model_stub()

from garbage_intel import git_integrity  # noqa: E402
from garbage_intel.git_integrity import (  # noqa: E402
    INTEGRITY_NOTE,
    REASON_CODES,
    validate_git,
    verify_git_integrity,
)
from garbage_intel.git_model import GitSource, coerce_source  # noqa: E402


def _git_dir_with_object(root: Path, payload: bytes) -> tuple[Path, str, bytes]:
    """Build a minimal on-disk .git with one zlib-compressed loose object."""
    raw = b"blob " + str(len(payload)).encode("ascii") + b"\0" + payload
    oid = hashlib.sha1(raw).hexdigest()
    git_dir = root / ".git"
    loose_dir = git_dir / "objects" / oid[:2]
    loose_dir.mkdir(parents=True)
    (loose_dir / oid[2:]).write_bytes(zlib.compress(raw))
    refs_dir = git_dir / "refs" / "heads"
    refs_dir.mkdir(parents=True)
    (refs_dir / "main").write_text(oid + "\n", encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return git_dir, oid, raw


def _object(payload: bytes, algorithm: str = "sha1") -> tuple[str, bytes]:
    """Return a Git object id and its stored bytes (header + NUL + payload)."""
    raw = b"blob " + str(len(payload)).encode("ascii") + b"\0" + payload
    return hashlib.new(algorithm, raw).hexdigest(), raw


def _reasons(report) -> set[str]:
    codes = set()
    for issue in report.issues:
        for part in issue.split():
            if part.startswith("reason="):
                codes.add(part.split("=", 1)[1])
    return codes


class ValidateGitTests(unittest.TestCase):
    def test_accepts_well_formed_source(self):
        oid_a, raw_a = _object(b"alpha")
        oid_b, raw_b = _object(b"beta")
        source = {
            "root": "/tmp/example",
            "objects": {oid_a: raw_a, oid_b: raw_b},
            "refs": {
                "HEAD": f"ref: refs/heads/main",
                "refs/heads/main": oid_a,
                "refs/tags/v1": oid_b,
            },
            "packed_refs": f"{oid_b} refs/tags/v1\n^{oid_b}\n",
            "packs": {"pack-abc.pack": b"pack-bytes"},
        }
        report = validate_git(source)
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.issues, [])
        self.assertEqual(report.totals["objects_total"], 2)
        self.assertEqual(report.totals["refs_valid"], 3)
        self.assertEqual(report.totals["packs_valid"], 1)
        self.assertIn("Tamper evidence", " ".join(report.notes))

    def test_reports_per_record_schema_errors_with_stable_codes(self):
        good_oid, good_raw = _object(b"good")
        source = {
            "objects": {
                good_oid: good_raw,
                "not-an-object-id": b"bad",
                good_oid.replace("0", "1", 1): "not-bytes",  # type: ignore[dict-item]
            },
            "refs": {
                "": good_oid,
                "refs/heads/main": "zzz",
                "bad\nref": good_oid,
            },
            "packed_refs": "this-is-not-a-ref-line\n" + f"{good_oid} refs/tags/ok\n",
            "packs": {"../escape": b"bytes", "pack-1": "not-bytes"},  # type: ignore[dict-item]
        }
        report = validate_git(source)
        self.assertFalse(report.valid)
        codes = _reasons(report)
        self.assertIn("object_id_invalid", codes)
        self.assertIn("object_value_invalid", codes)
        self.assertIn("ref_name_invalid", codes)
        self.assertIn("ref_target_invalid", codes)
        self.assertIn("packed_refs_line_invalid", codes)
        self.assertIn("pack_id_invalid", codes)
        self.assertIn("pack_value_invalid", codes)
        self.assertTrue(codes <= REASON_CODES)
        for issue in report.issues:
            self.assertIn(": reason=", issue)
        self.assertTrue(any("object[not-an-object-id]" in item for item in report.issues))
        self.assertTrue(any("ref[refs/heads/main]" in item for item in report.issues))
        self.assertTrue(any("packed_refs[line 1]" in item for item in report.issues))

    def test_malformed_field_types_are_reported_not_raised(self):
        source = {
            "root": 42,
            "objects": ["not", "a", "mapping"],
            "refs": 7,
            "packed_refs": b"bytes-not-text",
            "packs": "not-a-mapping",
        }
        report = validate_git(source)
        self.assertFalse(report.valid)
        codes = _reasons(report)
        self.assertIn("field_type_invalid", codes)
        self.assertIn("packed_refs_type_invalid", codes)

    def test_missing_required_fields_are_reported(self):
        report = validate_git({})
        self.assertFalse(report.valid)
        self.assertEqual(_reasons(report), {"field_missing"})
        self.assertTrue(all("field_missing" in item for item in report.issues))

    def test_input_is_never_mutated(self):
        oid, raw = _object(b"payload")
        source = {
            "objects": {oid: raw},
            "refs": {"refs/heads/main": oid},
            "packed_refs": None,
            "packs": {},
        }
        before = copy.deepcopy(source)
        validate_git(source)
        verify_git_integrity(source, {oid: hashlib.sha256(raw).hexdigest()})
        self.assertEqual(source, before)

        model = GitSource(objects={oid: raw}, refs={"refs/heads/main": oid})
        before_model = copy.deepcopy(model)
        validate_git(model)
        verify_git_integrity(model)
        self.assertEqual(model, before_model)

    def test_output_is_deterministic_and_bounded(self):
        bad = {f"bad-{index}": b"x" for index in range(250)}
        first = validate_git({"objects": bad, "refs": {}})
        reversed_source = {"objects": dict(reversed(list(bad.items()))), "refs": {}}
        second = validate_git(reversed_source)
        self.assertEqual(first.issues, second.issues)
        self.assertEqual(len(first.issues), 100)
        self.assertTrue(any("issue_limit_reached" in note for note in first.notes))
        self.assertEqual(first.totals["objects_total"], 250)

    def test_unsupported_argument_type_raises_type_error(self):
        with self.assertRaises(TypeError):
            validate_git(123)
        with self.assertRaises(TypeError):
            verify_git_integrity(object())

    def test_unreadable_path_is_reported_without_raising(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            report = validate_git(str(missing))
            self.assertFalse(report.valid)
            self.assertIn("source_coercion_failed", _reasons(report))

    def test_limit_exceeded_is_reported(self):
        huge = {f"{index:040x}": b"x" for index in range(20001)}
        report = validate_git({"objects": huge, "refs": {}})
        self.assertFalse(report.valid)
        self.assertIn("object_count_exceeded", _reasons(report))


    def test_bytes_like_payloads_are_accepted_without_mutation(self):
        oid_a, raw_a = _object(b"first")
        oid_b, raw_b = _object(b"second")
        byte_value = bytearray(raw_a)
        view_value = memoryview(raw_b)
        pack_value = bytearray(b"pack-bytes")
        source = {
            "objects": {oid_a: byte_value, oid_b: view_value},
            "refs": {"refs/heads/a": oid_a, "refs/heads/b": oid_b},
            "packs": {"pack-1": pack_value},
        }
        report = validate_git(source)
        self.assertTrue(report.valid, report.issues)
        report = verify_git_integrity(
            source, {oid_a: bytearray(b"sha256:" + hashlib.sha256(raw_a).hexdigest().encode())}
        )
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.totals["objects_verified"], 2)
        self.assertEqual(report.totals["declared_verified"], 1)
        self.assertEqual(byte_value, bytearray(raw_a))
        self.assertEqual(bytes(view_value), raw_b)
        self.assertEqual(pack_value, bytearray(b"pack-bytes"))

        model = GitSource(objects={oid_a: bytearray(raw_a)}, refs={})
        self.assertTrue(verify_git_integrity(model).valid)

    def test_clipped_key_ties_are_order_independent(self):
        name_a = "refs/heads/" + "a" * 300
        name_b = name_a + "\n"  # same 256-char sort prefix, different reason
        refs = {name_a: "bad-target", name_b: "0" * 40}
        forward = validate_git({"objects": {}, "refs": refs})
        backward = validate_git(
            {"objects": {}, "refs": dict(reversed(list(refs.items())))}
        )
        self.assertEqual(forward.issues, backward.issues)
        self.assertEqual(_reasons(forward), {"ref_name_invalid", "ref_target_invalid"})
        self.assertEqual(len(forward.issues), 2)
        # The two locators clip to the same text; ordering is decided by the
        # stable id of the full key, not by dict insertion order.
        self.assertEqual(forward.issues[0].split(":")[0], forward.issues[1].split(":")[0])


class VerifyGitIntegrityTests(unittest.TestCase):
    def test_matching_object_ids_and_declared_hashes(self):
        oid, raw = _object(b"content")
        declared = {oid: "sha256:" + hashlib.sha256(raw).hexdigest()}
        report = verify_git_integrity(
            {"objects": {oid: raw}, "refs": {"refs/heads/main": oid}}, declared
        )
        self.assertTrue(report.valid, report.issues)
        self.assertIsNone(report.first_mismatch)
        self.assertEqual(report.totals["objects_verified"], 1)
        self.assertEqual(report.totals["declared_verified"], 1)
        self.assertEqual(report.totals["refs_verified"], 1)
        self.assertIsNone(report.as_dict()["totals"]["first_mismatch"])
        self.assertIsNone(report.as_dict()["first_mismatch"])
        self.assertTrue(any("not a signature" in note for note in report.notes))
        self.assertTrue(any("not an external trust anchor" in note for note in report.notes))

    def test_tampered_object_reports_first_mismatch(self):
        oid, raw = _object(b"original")
        tampered = raw[:-2] + b"XX"
        report = verify_git_integrity({"objects": {oid: tampered}, "refs": {}})
        self.assertFalse(report.valid)
        self.assertIn("digest_mismatch", _reasons(report))
        expected = hashlib.sha1(tampered).hexdigest()
        self.assertEqual(
            report.first_mismatch,
            {
                "scope": "object",
                "key": oid,
                "reason": "digest_mismatch",
                "expected": oid,
                "actual": expected,
            },
        )
        self.assertEqual(report.totals["first_mismatch"], report.first_mismatch)
        self.assertEqual(report.totals["objects_mismatched"], 1)

    def test_declared_hash_mismatch_and_invalid_format(self):
        oid_a, raw_a = _object(b"aaa")
        oid_b, raw_b = _object(b"bbb")
        declared = {
            oid_a: "0" * 64,
            oid_b: "not-a-digest",
        }
        report = verify_git_integrity(
            {"objects": {oid_a: raw_a, oid_b: raw_b}, "refs": {}}, declared
        )
        self.assertFalse(report.valid)
        codes = _reasons(report)
        self.assertIn("declared_hash_mismatch", codes)
        self.assertIn("declared_hash_invalid", codes)
        self.assertEqual(report.first_mismatch["scope"], "declared")
        self.assertEqual(report.first_mismatch["key"], oid_a)
        self.assertEqual(report.first_mismatch["expected"], "0" * 64)
        self.assertEqual(report.as_dict()["first_mismatch"], report.first_mismatch)

    def test_declared_hash_without_object_is_reported(self):
        oid, _ = _object(b"missing")
        report = verify_git_integrity(
            {"objects": {}, "refs": {}}, {oid: "a" * 40}
        )
        self.assertFalse(report.valid)
        self.assertIn("declared_hash_missing", _reasons(report))
        self.assertEqual(report.first_mismatch["scope"], "declared")

    def test_ref_target_missing_for_loose_and_packed_refs(self):
        oid, raw = _object(b"present")
        absent = "f" * 40
        source = {
            "objects": {oid: raw},
            "refs": {"refs/heads/main": absent, "HEAD": "ref: refs/heads/main"},
            "packed_refs": f"{absent} refs/tags/broken\n",
        }
        report = verify_git_integrity(source)
        self.assertFalse(report.valid)
        self.assertEqual(_reasons(report), {"ref_target_missing"})
        self.assertEqual(report.totals["refs_missing"], 2)
        self.assertEqual(report.totals["refs_symbolic"], 1)
        self.assertEqual(report.first_mismatch["reason"], "ref_target_missing")
        self.assertIn(report.first_mismatch["scope"], {"ref", "packed_ref"})
        self.assertIn(report.first_mismatch["key"], {"refs/heads/main", "refs/tags/broken"})

    def test_first_mismatch_and_issues_are_order_independent(self):
        oid_a, raw_a = _object(b"aaa")
        oid_b, raw_b = _object(b"bbb")
        objects = {oid_a: raw_a[:-1] + b"X", oid_b: raw_b[:-1] + b"Y"}
        forward = verify_git_integrity({"objects": objects, "refs": {}})
        backward = verify_git_integrity(
            {"objects": dict(reversed(list(objects.items()))), "refs": {}}
        )
        self.assertEqual(forward.issues, backward.issues)
        self.assertEqual(forward.first_mismatch, backward.first_mismatch)
        self.assertEqual(forward.first_mismatch["key"], min(objects))

    def test_supplied_bytes_are_never_executed(self):
        oid, raw = _object(b"payload")
        marker = Path(tempfile.gettempdir()) / "garbage-git-integrity-should-not-exist"
        if marker.exists():
            marker.unlink()
        source_bytes = b"__import__('pathlib').Path(%r).write_text('pwned')" % str(marker).encode()
        stored = raw[:-1] + source_bytes
        report = verify_git_integrity({"objects": {oid: stored}, "refs": {}})
        self.assertFalse(report.valid)
        self.assertFalse(marker.exists(), "supplied bytes were executed")

        module_path = Path(git_integrity.__file__)
        source_text = module_path.read_text(encoding="utf-8")
        for forbidden in (
            "eval(",
            "exec(",
            "import subprocess",
            "from subprocess",
            "import socket",
            "os.system(",
        ):
            self.assertNotIn(forbidden, source_text)

    def test_malformed_source_does_not_raise(self):
        report = verify_git_integrity(
            {"objects": "not-a-mapping", "refs": [1, 2], "packed_refs": b"x", "packs": []}
        )
        self.assertFalse(report.valid)
        self.assertIn("field_type_invalid", _reasons(report))
        self.assertEqual(report.totals["objects_verified"], 0)

    def test_algorithm_parameter_controls_object_id_comparison(self):
        oid, raw = _object(b"sha256-payload", algorithm="sha256")
        self.assertEqual(len(oid), 64)
        report = verify_git_integrity(
            {"objects": {oid: raw}, "refs": {}}, algorithm="sha256"
        )
        self.assertTrue(report.valid, report.issues)
        wrong = verify_git_integrity(
            {"objects": {oid: raw}, "refs": {}}, algorithm="sha1"
        )
        self.assertFalse(wrong.valid)
        self.assertIn("digest_mismatch", _reasons(wrong))
        with self.assertRaises(ValueError):
            verify_git_integrity({"objects": {}, "refs": {}}, algorithm="md5")

    def test_oversized_source_is_reported_without_raising(self):
        huge = {f"{index:040x}": b"x" for index in range(20001)}
        report = verify_git_integrity({"objects": huge, "refs": {}})
        self.assertFalse(report.valid)
        self.assertIn("object_count_exceeded", _reasons(report))
        self.assertEqual(report.first_mismatch["reason"], "digest_mismatch")


    def test_filesystem_compressed_objects_verify_with_bounded_inflater(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir, oid, raw = _git_dir_with_object(Path(tmp), b"on disk")
            self.assertTrue(validate_git(str(git_dir)).valid)
            declared = {oid: "sha256:" + hashlib.sha256(raw).hexdigest()}
            for source in (str(git_dir), coerce_source(git_dir)):
                report = verify_git_integrity(source, declared)
                self.assertTrue(report.valid, report.issues)
                self.assertIsNone(report.first_mismatch)
                self.assertEqual(report.totals["objects_verified"], 1)
                self.assertEqual(report.totals["declared_verified"], 1)
                self.assertEqual(report.totals["refs_verified"], 1)
                self.assertTrue(any("Tamper evidence" in note for note in report.notes))

    def test_filesystem_tampered_object_reports_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir, oid, _ = _git_dir_with_object(Path(tmp), b"original")
            tampered = b"blob 8\0tampered"  # wrong body, same declared object id
            (git_dir / "objects" / oid[:2] / oid[2:]).write_bytes(zlib.compress(tampered))
            report = verify_git_integrity(str(git_dir))
            self.assertFalse(report.valid)
            self.assertIn("digest_mismatch", _reasons(report))
            self.assertEqual(report.first_mismatch["scope"], "object")
            self.assertEqual(report.first_mismatch["expected"], oid)
            self.assertEqual(
                report.first_mismatch["actual"], hashlib.sha1(tampered).hexdigest()
            )

    def test_filesystem_corrupt_zlib_stream_reports_decode_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir, oid, _ = _git_dir_with_object(Path(tmp), b"payload")
            (git_dir / "objects" / oid[:2] / oid[2:]).write_bytes(b"\x78\x9cnot-zlib")
            report = verify_git_integrity(str(git_dir))
            self.assertFalse(report.valid)
            self.assertIn("object_decode_failed", _reasons(report))
            self.assertEqual(report.first_mismatch["scope"], "object")
            self.assertEqual(report.first_mismatch["reason"], "object_decode_failed")


if __name__ == "__main__":
    unittest.main()
