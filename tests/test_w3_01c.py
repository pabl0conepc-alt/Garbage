"""Area 01, G-0035..G-0050: acquisition planning and offline verification.

Run only this module:
    python3 -m unittest tests.test_w3_01c
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from garbage_intel.acquisition_ops import (
    ApprovedMountTool,
    DeduplicatedBlockStore,
    Derivative,
    ExportItem,
    MountRequest,
    OriginalEvidence,
    OriginalEvidenceWriteError,
    RetentionPolicy,
    ThroughputSample,
    AcquisitionDestination,
    AcquisitionPlanningError,
    assert_analyzer_target_allowed,
    assert_no_original_write,
    assert_parseable,
    assert_separate_destination,
    authorize_destruction,
    authorize_mount,
    build_export_receipt,
    build_mount_record,
    build_package_manifest,
    check_destination,
    check_destruction,
    compare_image_blocks,
    compare_validation_streams,
    estimate_duration,
    hash_readable,
    plan_storage,
    preflight_bytes,
    preflight_image,
    probe_volume_id,
    record_validation_copy,
    render_export_receipt,
    render_mount_command,
    render_package_verification,
    render_storage_plan,
    review_retention,
    sample_throughput,
    verifier_script,
    verify_export_receipt,
    verify_package,
    EvidenceLineage,
    WorkingCopy,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


class DurationTests(unittest.TestCase):
    def test_g0035_duration_from_measured_sample(self):
        sample = ThroughputSample(1_000_000, 2.0, "read-only probe")
        estimate = estimate_duration(10_000_000, [sample])
        self.assertEqual(estimate.rate_bytes_per_second, 500_000.0)
        self.assertEqual(estimate.estimated_seconds, 20.0)
        self.assertEqual(estimate.sample_count, 1)
        self.assertEqual(estimate.basis, "measured_sample")
        self.assertEqual(sample.as_dict()["bytes_per_second"], 500_000.0)

    def test_g0035_weighted_rate_and_overhead(self):
        samples = [ThroughputSample(100, 1.0), ThroughputSample(300, 3.0)]
        estimate = estimate_duration(1000, (item for item in samples), overhead_seconds=5)
        self.assertEqual(estimate.rate_bytes_per_second, 100.0)
        self.assertEqual(estimate.estimated_seconds, 15.0)
        self.assertEqual(estimate.sample_count, 2)

    def test_g0035_sample_callback_is_read_only_and_length_checked(self):
        sample = sample_throughput(
            lambda offset, size: b"x" * size, sample_bytes=4096, offset=512, label="sample"
        )
        self.assertEqual(sample.bytes_read, 4096)
        self.assertEqual(sample.label, "sample")
        self.assertGreater(sample.bytes_per_second, 0)
        with self.assertRaises(AcquisitionPlanningError):
            sample_throughput(lambda offset, size: b"short", sample_bytes=64)
        with self.assertRaises(AcquisitionPlanningError):
            estimate_duration(100, [])

    def test_g0035_invalid_measurements_rejected(self):
        with self.assertRaises(AcquisitionPlanningError):
            ThroughputSample(0, 1.0)
        with self.assertRaises(AcquisitionPlanningError):
            ThroughputSample(1, 0.0)
        with self.assertRaises(AcquisitionPlanningError):
            sample_throughput(None)


class StorageTests(unittest.TestCase):
    def test_g0036_breakdown_and_render(self):
        plan = plan_storage(
            1000,
            index_percent=10,
            verification_copies=2,
            block_map_bytes=100,
            reserve_percent=5,
        )
        self.assertEqual(plan.index_bytes, 100)
        self.assertEqual(plan.verification_bytes, 2000)
        self.assertEqual(plan.reserve_bytes, 50)
        self.assertEqual(plan.total_bytes, 3250)
        self.assertEqual(plan.additional_bytes, 2250)
        text = render_storage_plan(plan)
        self.assertIn("indices temporarios", text)
        self.assertIn("espaco adicional: 2.2 KiB", text)
        self.assertEqual(plan.as_dict()["total_bytes"], 3250)

    def test_g0036_ceiling_and_bounds(self):
        self.assertEqual(plan_storage(1, index_percent=10).index_bytes, 1)
        with self.assertRaises(AcquisitionPlanningError):
            plan_storage(100, verification_copies=9)
        with self.assertRaises(AcquisitionPlanningError):
            plan_storage(100, index_percent=101)
        with self.assertRaises(AcquisitionPlanningError):
            render_storage_plan("not a plan")


class DestinationTests(unittest.TestCase):
    def test_g0037_observation_and_comparison(self):
        with tempfile.TemporaryDirectory() as folder:
            observed = probe_volume_id(folder)
            self.assertIsInstance(observed, int)
        self.assertIsNone(probe_volume_id(Path(folder) / "does-not-exist"))
        separate = AcquisitionDestination(
            path="/data/acq", volume_id=11, database_volume_id=22
        )
        self.assertTrue(check_destination(separate).ok)
        self.assertTrue(check_destination(separate).separate)
        shared = AcquisitionDestination(
            path="/data/acq", volume_id=11, database_volume_id=11
        )
        result = check_destination(shared)
        self.assertFalse(result.ok)
        self.assertFalse(result.separate)
        self.assertIn("shares the database volume", " ".join(result.issues))
        with self.assertRaises(AcquisitionPlanningError):
            assert_separate_destination(shared)

    def test_g0037_unknown_volume_is_not_claimed_separate(self):
        unknown = AcquisitionDestination(path="/data/acq", volume_id=1)
        result = check_destination(unknown)
        self.assertIsNone(result.separate)
        self.assertFalse(result.ok)
        declared = AcquisitionDestination(
            path="/data/acq", declared_separate=False
        )
        self.assertTrue(check_destination(declared).ok)


class BlockStoreTests(unittest.TestCase):
    def test_g0038_logical_deduplication_with_immutable_refs(self):
        store = DeduplicatedBlockStore()
        first = store.add("case-1", 0, SHA_A, 512)
        second = store.add("case-2", 0, SHA_A, 512)
        self.assertTrue(first.is_new_block)
        self.assertFalse(second.is_new_block)
        self.assertEqual(first.stored_bytes_delta, 512)
        self.assertEqual(second.stored_bytes_delta, 0)
        stats = store.stats()
        self.assertEqual(stats.distinct_blocks, 1)
        self.assertEqual(stats.references, 2)
        self.assertEqual(stats.logical_bytes, 1024)
        self.assertEqual(stats.stored_bytes, 512)
        self.assertEqual(stats.saved_bytes, 512)
        self.assertEqual(store.block(SHA_A).ref_count, 2)
        self.assertEqual([ref.case_id for ref in store.refs("case-2")], ["case-2"])
        self.assertEqual(store.as_dict()["stats"]["saved_bytes"], 512)

    def test_g0038_conflicting_reference_is_refused(self):
        store = DeduplicatedBlockStore()
        store.add("case-1", 0, SHA_A, 512)
        with self.assertRaises(AcquisitionPlanningError):
            store.add("case-1", 0, SHA_B, 512)
        with self.assertRaises(AcquisitionPlanningError):
            store.add("case-2", 1, SHA_A, 1024)
        repeated = store.add("case-1", 0, SHA_A, 512)
        self.assertEqual(repeated.stored_bytes_delta, 0)
        self.assertIsNone(store.block(SHA_C))

    def test_g0039_identical_blocks_keep_both_images(self):
        result = compare_image_blocks(
            {0: SHA_A, 1: SHA_B},
            {0: SHA_A, 5: SHA_B, 2: SHA_C},
            a_id="image-a",
            b_id="image-b",
        )
        self.assertEqual(result.same_position, ((0, SHA_A),))
        self.assertEqual(result.moved, ((1, 5, SHA_B),))
        self.assertEqual(result.only_b, ((2, SHA_C),))
        self.assertEqual(result.shared_hashes, (SHA_A, SHA_B))
        self.assertTrue(result.independent_copies_preserved)
        self.assertEqual(result.as_dict()["image_a"], "image-a")
        with self.assertRaises(AcquisitionPlanningError):
            compare_image_blocks({0: "not-a-digest"}, {})


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.policy = RetentionPolicy(
            case_id="case-1", raw_days=30, working_copy_days=7
        )
        self.review = review_retention(
            self.policy, "2026-01-01T00:00:00Z", "2026-01-10T00:00:00Z"
        )

    def test_g0040_review_and_last_verified_basis(self):
        original = self.review.item("original")
        working = self.review.item("working_copy")
        derivative = self.review.item("derivative")
        self.assertEqual(original.age_days, 9)
        self.assertFalse(original.due)
        self.assertTrue(working.due)
        self.assertEqual(working.due_on, "2026-01-08")
        self.assertIsNone(derivative.due_on)
        self.assertEqual(self.review.due_kinds, ("working_copy",))
        self.assertEqual(self.review.as_dict()["basis"], "acquired_at")
        policy = RetentionPolicy(
            case_id="case-1", raw_days=30, working_copy_days=7, basis="last_verified"
        )
        recent = review_retention(
            policy,
            "2026-01-01T00:00:00Z",
            "2026-01-10T00:00:00Z",
            last_verified="2026-01-09T00:00:00Z",
        )
        self.assertEqual(recent.item("working_copy").age_days, 1)
        self.assertFalse(recent.item("working_copy").due)

    def test_g0040_policy_can_be_paused(self):
        policy = RetentionPolicy(
            case_id="case-1", raw_days=30, enabled=False
        )
        review = review_retention(
            policy, "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z"
        )
        self.assertFalse(review.item("original").due)
        self.assertEqual(review.item("original").action, "policy_paused")

    def test_g0041_authorization_never_targets_original(self):
        authorization = authorize_destruction(
            self.policy,
            self.review,
            target="working_copy",
            source_sha256=SHA_A,
            reason_code="redundant-copy",
            authorization_id="auth-1",
            authorized_at="2026-01-10T00:00:00Z",
        )
        self.assertEqual(authorization.not_before, "2026-01-08T00:00:00Z")
        self.assertEqual(authorization.as_dict()["target"], "working_copy")
        allowed = check_destruction(
            authorization, self.review, as_of="2026-01-10T00:00:00Z"
        )
        self.assertTrue(allowed.allowed)
        early = check_destruction(
            authorization, self.review, as_of="2026-01-07T00:00:00Z"
        )
        self.assertFalse(early.allowed)
        self.assertIn("not yet effective", " ".join(early.reasons))
        with self.assertRaises(AcquisitionPlanningError):
            authorize_destruction(
                self.policy,
                self.review,
                target="original",
                source_sha256=SHA_A,
                reason_code="oops",
            )
        with self.assertRaises(AcquisitionPlanningError):
            authorize_destruction(
                self.policy,
                self.review,
                target="derivative",
                source_sha256=SHA_A,
                reason_code="oops",
            )

    def test_g0040_invalid_policy(self):
        with self.assertRaises(AcquisitionPlanningError):
            RetentionPolicy(case_id="case-1")
        with self.assertRaises(AcquisitionPlanningError):
            RetentionPolicy(case_id="case-1", raw_days=0)
        with self.assertRaises(AcquisitionPlanningError):
            RetentionPolicy(case_id="case-1", raw_days=1, basis="now")


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.original = OriginalEvidence(
            storage_path="/cases/case-1/original.dd",
            sha256=SHA_A,
            size_bytes=4096,
            acquired_at="2026-01-01T00:00:00Z",
        )
        self.lineage = EvidenceLineage("case-1", self.original).with_working_copy(
            WorkingCopy("/work/case-1/work.dd", SHA_B, 4096, SHA_A)
        )

    def test_g0042_roles_are_distinct_and_immutable(self):
        self.assertTrue(self.original.immutable)
        self.assertEqual(set(self.lineage.paths_by_role()), {"original", "working_copy"})
        enriched = self.lineage.add_derivative(
            Derivative("/analysis/case-1/index.db", SHA_C, 128, SHA_B, "index")
        )
        self.assertEqual(len(self.lineage.derivatives), 0)
        self.assertEqual(len(enriched.derivatives), 1)
        self.assertEqual(enriched.as_dict()["derivatives"][0]["kind"], "index")
        with self.assertRaises(AcquisitionPlanningError):
            enriched.add_derivative(
                Derivative("/analysis/x", SHA_C, 1, SHA_A + "0", "index")
            )
        with self.assertRaises(AcquisitionPlanningError):
            OriginalEvidence(
                "/cases/x/original.dd", SHA_A, 1, "2026-01-01T00:00:00Z", immutable=False
            )
        with self.assertRaises(AcquisitionPlanningError):
            EvidenceLineage(
                "case-1",
                self.original,
                WorkingCopy("/work/x", SHA_B, 1, SHA_C),
            )

    def test_g0043_writes_to_original_are_refused(self):
        original = "/cases/case-1/original.dd"
        with self.assertRaises(OriginalEvidenceWriteError):
            assert_no_original_write(original, "/cases/case-1/../case-1/original.dd")
        # Compare resolved paths: a rooted POSIX path gains a drive letter on
        # Windows, so the raw Path objects differ by construction.
        self.assertEqual(
            os.path.abspath(assert_no_original_write(original, original, mode="read")),
            os.path.abspath(original),
        )
        self.assertEqual(
            os.path.abspath(assert_no_original_write(original, "/work/case-1/work.dd")),
            os.path.abspath("/work/case-1/work.dd"),
        )
        with self.assertRaises(OriginalEvidenceWriteError):
            assert_analyzer_target_allowed(
                self.lineage, self.original.storage_path, mode="append"
            )
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "original.dd"
            source.write_bytes(b"evidence")
            alias = Path(folder) / "alias.dd"
            alias.symlink_to(source)
            with self.assertRaises(OriginalEvidenceWriteError):
                assert_no_original_write(source, alias)
        with self.assertRaises(AcquisitionPlanningError):
            assert_no_original_write(original, "/tmp/x", mode="execute")


class MountTests(unittest.TestCase):
    def setUp(self):
        self.tools = {
            "imager": ApprovedMountTool("imager", "1.2", "--read-only"),
            "legacy": ApprovedMountTool("legacy", "0.9", "-r", approved=False),
        }
        self.request = MountRequest(
            SHA_A,
            "imager",
            ("--read-only",),
            "/mnt/case-1",
            "2026-01-01T00:00:00Z",
            tool_version="1.2",
            image_path="/cases/case-1/original.dd",
        )

    def test_g0044_allow_list_and_read_only_flag(self):
        allowed = authorize_mount(self.request, self.tools, authorization_id="m-1")
        self.assertTrue(allowed.allowed)
        self.assertTrue(allowed.read_only)
        self.assertEqual(allowed.tool_version, "1.2")
        writable = authorize_mount(
            MountRequest(SHA_A, "imager", ("--rw",), "/mnt/x", "2026-01-01T00:00:00Z"),
            self.tools,
        )
        self.assertFalse(writable.allowed)
        self.assertIn("write-capable", " ".join(writable.reasons))
        unknown = authorize_mount(
            MountRequest(SHA_A, "other", ("-r",), "/mnt/x", "2026-01-01T00:00:00Z"),
            self.tools,
        )
        self.assertFalse(unknown.allowed)
        self.assertIn("allow-list", " ".join(unknown.reasons))
        refused = authorize_mount(
            MountRequest(SHA_A, "legacy", ("-r",), "/mnt/x", "2026-01-01T00:00:00Z"),
            self.tools,
        )
        self.assertFalse(refused.allowed)
        onto_original_request = MountRequest(
            SHA_A,
            "imager",
            ("--read-only",),
            self.request.image_path,
            "2026-01-01T00:00:00Z",
        )
        onto_original = authorize_mount(
            onto_original_request, self.tools, original_path=self.request.image_path
        )
        self.assertFalse(onto_original.allowed)
        self.assertIn("original evidence path", " ".join(onto_original.reasons))

    def test_g0045_record_contains_command_tool_version_and_options(self):
        authorization = authorize_mount(self.request, self.tools, authorization_id="m-1")
        command = render_mount_command(self.request, self.tools["imager"])
        self.assertEqual(
            command,
            ("imager", "--read-only", "/cases/case-1/original.dd", "/mnt/case-1"),
        )
        record = build_mount_record(
            authorization, self.request, self.tools["imager"], recorded_at="2026-01-01T01:00:00Z"
        )
        payload = record.as_dict()
        self.assertEqual(payload["tool_version"], "1.2")
        self.assertEqual(payload["options"], ["--read-only"])
        self.assertEqual(payload["command"], list(command))
        self.assertEqual(payload["recorded_at"], "2026-01-01T01:00:00Z")


class PreflightTests(unittest.TestCase):
    def test_g0046_truncation_is_reported_before_parsing(self):
        report = preflight_bytes(b"abc", declared_bytes=10)
        self.assertTrue(report.truncated)
        self.assertEqual(report.missing_bytes, 7)
        self.assertFalse(report.safe_to_parse)
        self.assertIn("truncated", report.as_dict()["issues"][0])
        with self.assertRaises(AcquisitionPlanningError):
            assert_parseable(report)

    def test_g0047_declared_and_internal_sizes(self):
        mismatch = preflight_image(100, declared_bytes=100, internal_bytes=120)
        self.assertEqual(mismatch.size_delta, -20)
        self.assertFalse(mismatch.consistent)
        self.assertFalse(mismatch.safe_to_parse)
        clean = preflight_image(100, declared_bytes=100, internal_bytes=100)
        self.assertTrue(clean.safe_to_parse)
        assert_parseable(clean)
        empty = preflight_image(0)
        self.assertFalse(empty.safe_to_parse)
        with self.assertRaises(AcquisitionPlanningError):
            preflight_image(-1)
        with self.assertRaises(AcquisitionPlanningError):
            assert_parseable("not a report")


class ValidationCopyTests(unittest.TestCase):
    def test_g0048_independent_stream_comparison(self):
        original = hashlib.sha256(b"evidence bytes").hexdigest()
        source = io.BytesIO(b"evidence bytes")
        copy = io.BytesIO(b"evidence bytes")
        result = compare_validation_streams(source, copy)
        self.assertTrue(result.hashes_match)
        self.assertTrue(result.sizes_match)
        self.assertTrue(result.independent)
        self.assertEqual(result.source.bytes_read, 14)
        self.assertFalse(source.closed)
        self.assertFalse(copy.closed)
        record = record_validation_copy(
            "case-1", original, original, 14, created_at="2026-01-01T00:00:00Z"
        )
        self.assertTrue(record.hashes_match)
        self.assertEqual(record.algorithm, "sha256")
        self.assertTrue(record.as_dict()["independent"])

    def test_g0048_mismatch_and_sha512(self):
        result = compare_validation_streams(
            io.BytesIO(b"one"), io.BytesIO(b"two")
        )
        self.assertFalse(result.hashes_match)
        self.assertTrue(result.issues)
        digest = hash_readable(io.BytesIO(b"abc"), algorithm="sha512")
        self.assertEqual(len(digest.digest), 128)
        self.assertEqual(digest.bytes_read, 3)
        with self.assertRaises(AcquisitionPlanningError):
            hash_readable(object())
        with self.assertRaises(AcquisitionPlanningError):
            hash_readable(io.BytesIO(b"x"), algorithm="md5")


class ExportReceiptTests(unittest.TestCase):
    def test_g0049_receipt_is_deterministic_and_verifiable(self):
        items = (
            ExportItem("evidence/a.dd", 4, SHA_A, "application/octet-stream"),
            ExportItem("reports/b.txt", 8, SHA_B, "text/plain"),
        )
        receipt = build_export_receipt(
            "case-1", items, receipt_id="r-1", created_at="2026-01-01T00:00:00Z"
        )
        twin = build_export_receipt(
            "case-1", reversed(items), receipt_id="r-2", created_at="2026-01-02T00:00:00Z"
        )
        self.assertEqual(receipt.manifest_sha256, twin.manifest_sha256)
        self.assertEqual(receipt.total_bytes, 12)
        self.assertTrue(verify_export_receipt(receipt, items).match)
        self.assertIn("evidence/a.dd", render_export_receipt(receipt))
        check = verify_export_receipt(
            receipt,
            (items[0], ExportItem("reports/b.txt", 9, SHA_B)),
        )
        self.assertFalse(check.match)
        self.assertEqual(check.mismatched, ("reports/b.txt",))
        self.assertEqual(check.as_dict()["manifest_matches"], True)
        missing = verify_export_receipt(receipt, (items[0],))
        self.assertEqual(missing.missing, ("reports/b.txt",))

    def test_g0049_unsafe_paths_and_duplicates_rejected(self):
        with self.assertRaises(AcquisitionPlanningError):
            ExportItem("../outside.txt", 1, SHA_A)
        with self.assertRaises(AcquisitionPlanningError):
            ExportItem("/tmp/absolute.txt", 1, SHA_A)
        with self.assertRaises(AcquisitionPlanningError):
            build_export_receipt(
                "case-1",
                (ExportItem("a", 1, SHA_A), ExportItem("a", 1, SHA_A)),
            )


class OfflinePackageTests(unittest.TestCase):
    def test_g0050_manifest_and_verification_without_garbage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_bytes(b"alpha")
            (root / "sub").mkdir()
            (root / "sub" / "b.bin").write_bytes(b"bravo")
            manifest = build_package_manifest(
                root, ["a.txt", "sub/b.bin"], package_id="pkg-1", created_at="2026-01-01T00:00:00Z"
            )
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual([item["path"] for item in manifest["files"]], ["a.txt", "sub/b.bin"])
            (root / "acquisition-manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            report = verify_package(root)
            self.assertTrue(report.valid, report.as_dict())
            self.assertEqual(report.checked, 2)
            self.assertEqual(report.package_id, "pkg-1")
            self.assertIn("valido: sim", render_package_verification(report))

            (root / "a.txt").write_bytes(b"tampered")
            report = verify_package(root)
            self.assertFalse(report.valid)
            self.assertEqual(report.mismatched, ("a.txt",))

            (root / "a.txt").unlink()
            report = verify_package(root)
            self.assertEqual(report.missing, ("a.txt",))

            (root / "extra.txt").write_bytes(b"extra")
            report = verify_package(root)
            self.assertEqual(report.unexpected, ("extra.txt",))

    def test_g0050_bad_manifest_and_unsafe_entries_are_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_bytes(b"alpha")
            missing = verify_package(root)
            self.assertFalse(missing.valid)
            self.assertIn("manifest not found", missing.issues)
            bad = dict(build_package_manifest(root, ["a.txt"], package_id="p"))
            bad["schema_version"] = 99
            self.assertFalse(verify_package(root, manifest=bad).valid)
            unsafe = dict(build_package_manifest(root, ["a.txt"], package_id="p"))
            unsafe["files"] = [{"path": "../escape", "size_bytes": 1, "sha256": SHA_A}]
            report = verify_package(root, manifest=unsafe)
            self.assertFalse(report.valid)
            self.assertTrue(report.issues)

    def test_g0050_standalone_script_is_pure_stdlib(self):
        script = verifier_script()
        self.assertNotIn("garbage_intel", script)
        self.assertIn("import hashlib", script)
        compile(script, "verify.py", "exec")


class GapRegressionTests(unittest.TestCase):
    """W10 gap closure: behaviour that the area documentation promises."""

    def test_g0048_sha512_validation_record_is_supported(self):
        digest = hashlib.sha512(b"abc").hexdigest()
        record = record_validation_copy(
            "case-1",
            digest,
            digest,
            3,
            created_at="2026-01-01T00:00:00Z",
            algorithm="sha512",
        )
        self.assertEqual(record.algorithm, "sha512")
        self.assertEqual(len(record.source_sha256), 128)
        self.assertTrue(record.hashes_match)
        self.assertEqual(record.as_dict()["source_sha256"], digest)
        with self.assertRaises(AcquisitionPlanningError):
            record_validation_copy("case-1", SHA_A, SHA_A, 3, algorithm="sha512")

    def test_g0045_record_must_match_authorization(self):
        tools = {"imager": ApprovedMountTool("imager", "1.2", "--read-only")}
        request = MountRequest(
            SHA_A,
            "imager",
            ("--read-only",),
            "/mnt/case-1",
            "2026-01-01T00:00:00Z",
            tool_version="1.2",
            image_path="/cases/original.dd",
        )
        authorization = authorize_mount(
            request, tools, authorization_id="m-1", original_path=request.image_path
        )
        record = build_mount_record(
            authorization, request, tools["imager"], recorded_at="2026-01-01T01:00:00Z"
        )
        self.assertEqual(record.mount_point, "/mnt/case-1")
        self.assertEqual(authorization.as_dict()["mount_point"], "/mnt/case-1")
        altered = MountRequest(
            SHA_B,
            "imager",
            ("--read-only", "--rw"),
            "/mnt/evil",
            "2026-01-01T00:00:00Z",
            tool_version="1.2",
            image_path="/cases/other.dd",
        )
        with self.assertRaises(AcquisitionPlanningError):
            build_mount_record(authorization, altered, tools["imager"])
        wrong_mount = MountRequest(
            SHA_A,
            "imager",
            ("--read-only",),
            "/mnt/evil",
            "2026-01-01T00:00:00Z",
            tool_version="1.2",
            image_path=request.image_path,
        )
        with self.assertRaises(AcquisitionPlanningError):
            build_mount_record(authorization, wrong_mount, tools["imager"])
        with self.assertRaises(AcquisitionPlanningError):
            build_mount_record(
                authorization, request, ApprovedMountTool("imager", "2.0", "--read-only")
            )

    def test_g0049_duplicate_observed_items_are_reported(self):
        item = ExportItem("x.bin", 1, SHA_A)
        receipt = build_export_receipt(
            "case-1", [item], receipt_id="r", created_at="2026-01-01T00:00:00Z"
        )
        self.assertTrue(verify_export_receipt(receipt, [item]).match)
        check = verify_export_receipt(receipt, [item, item])
        self.assertFalse(check.match)
        self.assertEqual(check.duplicates, ("x.bin",))
        self.assertEqual(check.as_dict()["duplicates"], ["x.bin"])

    def test_g0050_symlinked_parent_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            real = root / "real"
            real.mkdir()
            (real / "f.txt").write_bytes(b"x")
            (root / "alias").symlink_to(real, target_is_directory=True)
            with self.assertRaises(AcquisitionPlanningError):
                build_package_manifest(root, ["alias/f.txt"])
            manifest = build_package_manifest(root, ["real/f.txt"], package_id="p")
            report = verify_package(root, manifest=manifest)
            self.assertFalse(report.valid)
            self.assertIn("unexpected symlink skipped: alias", report.issues)

    def test_g0050_standalone_script_aligns_with_library_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_bytes(b"alpha")
            (root / "verify.py").write_text(verifier_script(), encoding="utf-8")
            manifest = {
                "schema_version": 1,
                "package_id": "pkg",
                "created_at": "2026-01-01T00:00:00Z",
                "files": [
                    {
                        "path": "a.txt",
                        "size_bytes": 5,
                        "sha256": hashlib.sha256(b"alpha").hexdigest(),
                    }
                ],
            }
            (root / "acquisition-manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            clean = subprocess.run(
                [sys.executable, "verify.py"], cwd=root, capture_output=True, text=True
            )
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            self.assertTrue(verify_package(root).valid)

            (root / "outside").mkdir()
            (root / "outside" / "secret.txt").write_bytes(b"secret")
            (root / "link.txt").symlink_to(root / "outside" / "secret.txt")
            (root / "C:win.txt").write_bytes(b"win")
            (root / "sub").mkdir()
            manifest["files"].extend(
                [
                    {
                        "path": "link.txt",
                        "size_bytes": 6,
                        "sha256": hashlib.sha256(b"secret").hexdigest(),
                    },
                    {
                        "path": "C:win.txt",
                        "size_bytes": 3,
                        "sha256": hashlib.sha256(b"win").hexdigest(),
                    },
                    {
                        "path": "sub/../a.txt",
                        "size_bytes": 5,
                        "sha256": hashlib.sha256(b"alpha").hexdigest(),
                    },
                ]
            )
            (root / "acquisition-manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            unsafe = subprocess.run(
                [sys.executable, "verify.py"], cwd=root, capture_output=True, text=True
            )
            self.assertEqual(unsafe.returncode, 1, unsafe.stdout + unsafe.stderr)
            for marker in ("unsafe path", "unexpected"):
                self.assertIn(marker, unsafe.stdout)
            self.assertFalse(verify_package(root).valid)


if __name__ == "__main__":
    unittest.main()
