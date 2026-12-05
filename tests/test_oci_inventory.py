"""Catálogo, área 10: manifest OCI, comparação de digests e relatório de layers."""

import copy
import gzip
import json
import unittest
from unittest.mock import patch

from garbage_intel.oci_inventory import (
    OCI_MANIFEST_MEDIA_TYPES,
    classify_manifest,
    compare_digests,
    explain_manifest,
    export_manifest,
    index_manifest,
    layer_report,
    sha256_digest,
    track_manifest,
    validate_manifest,
)
from garbage_intel.errors import ValidationError

CONFIG = b'{"architecture":"amd64","os":"linux"}'
LAYER_PLAIN = b"plain layer bytes"
LAYER_UNCOMPRESSED = b"hello world " * 50
LAYER_GZIP = gzip.compress(LAYER_UNCOMPRESSED)
GZIP_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
PLAIN_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar"
MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"


def make_manifest(*, annotations=None, media_type=MANIFEST_MEDIA_TYPE, extra_layer=None):
    manifest = {
        "schemaVersion": 2,
        "mediaType": media_type,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": sha256_digest(CONFIG),
            "size": len(CONFIG),
        },
        "layers": [
            {
                "mediaType": PLAIN_MEDIA_TYPE,
                "digest": sha256_digest(LAYER_PLAIN),
                "size": len(LAYER_PLAIN),
            },
            {
                "mediaType": GZIP_MEDIA_TYPE,
                "digest": sha256_digest(LAYER_GZIP),
                "size": len(LAYER_GZIP),
            },
        ],
    }
    if annotations is not None:
        manifest["layers"][1]["annotations"] = annotations
    if extra_layer is not None:
        manifest["layers"].append(extra_layer)
    return manifest


def exported_blobs():
    return {
        sha256_digest(CONFIG): CONFIG,
        sha256_digest(LAYER_PLAIN): LAYER_PLAIN,
        sha256_digest(LAYER_GZIP): LAYER_GZIP,
    }


class DigestTests(unittest.TestCase):
    def test_sha256_digest_and_media_types(self):
        self.assertEqual(
            sha256_digest(b"a"),
            "sha256:ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
        )
        self.assertIn(MANIFEST_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPES)
        with self.assertRaisesRegex(ValidationError, "blob data must be bytes"):
            sha256_digest("not bytes")


class ValidateManifestTests(unittest.TestCase):
    def test_valid_manifest_with_exported_blobs(self):
        result = validate_manifest(make_manifest(), blobs=exported_blobs())
        self.assertTrue(result["valid"])
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["media_type"], MANIFEST_MEDIA_TYPE)
        self.assertEqual(result["config"]["status"], "verified")
        self.assertEqual([layer["status"] for layer in result["layers"]], ["verified", "verified"])
        self.assertEqual(
            result["counts"],
            {"verified": 3, "mismatch": 0, "not_exported": 0, "blobs_supplied": 3},
        )
        self.assertEqual((result["problems"], result["blob_mismatches"]), ([], []))

    def test_accepts_json_bytes_and_docker_media_type(self):
        manifest = make_manifest(
            media_type="application/vnd.docker.distribution.manifest.v2+json"
        )
        result = validate_manifest(json.dumps(manifest).encode("utf-8"))
        self.assertTrue(result["valid"])
        self.assertEqual(result["counts"]["not_exported"], 3)
        result = validate_manifest(json.dumps(manifest))
        self.assertEqual(result["media_type"], manifest["mediaType"])

    def test_rejects_bad_structure(self):
        cases = []
        bad_version = make_manifest()
        bad_version["schemaVersion"] = 1
        cases.append((bad_version, "schemaVersion must be 2"))
        bad_version = make_manifest()
        bad_version["schemaVersion"] = "2"
        cases.append((bad_version, "schemaVersion must be 2"))
        bad_version = make_manifest()
        bad_version["schemaVersion"] = True
        cases.append((bad_version, "schemaVersion must be 2"))
        bad_media = make_manifest()
        bad_media["mediaType"] = "application/vnd.oci.image.index.v1+json"
        cases.append((bad_media, "mediaType must be one of"))
        bad_config = make_manifest()
        bad_config["config"]["digest"] = "sha256:abc"
        cases.append((bad_config, r"config\.digest"))
        bad_layers = make_manifest()
        bad_layers["layers"] = "not a list"
        cases.append((bad_layers, "layers must be a list"))
        bad_layer = make_manifest()
        bad_layer["layers"][0]["digest"] = "md5:1234"
        cases.append((bad_layer, r"layers\[0\]\.digest"))
        bad_size = make_manifest()
        bad_size["layers"][1]["size"] = -1
        cases.append((bad_size, r"layers\[1\]\.size"))
        bad_size = make_manifest()
        bad_size["config"]["size"] = True
        cases.append((bad_size, r"config\.size"))
        bad_json = make_manifest()
        bad_json["config"]["annotations"] = []
        cases.append((bad_json, r"config\.annotations"))
        for manifest, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    validate_manifest(manifest)
        with self.assertRaisesRegex(ValidationError, "manifest must be valid JSON"):
            validate_manifest("{not json")
        with self.assertRaisesRegex(ValidationError, "manifest must be a JSON object"):
            validate_manifest([1, 2, 3])

    def test_detects_corrupted_exported_bytes_and_bad_blob_key(self):
        blobs = exported_blobs()
        blobs[sha256_digest(LAYER_PLAIN)] = b"tampered bytes"
        blobs["sha256:" + "0" * 64] = b"unrelated"
        result = validate_manifest(make_manifest(), blobs=blobs)
        self.assertFalse(result["valid"])
        self.assertEqual(result["layers"][0]["status"], "mismatch")
        self.assertEqual(
            result["layers"][0]["actual"], sha256_digest(b"tampered bytes")
        )
        self.assertEqual(result["counts"]["mismatch"], 1)
        # Both the corrupted layer blob and the unrelated key fail their own key.
        self.assertEqual(len(result["blob_mismatches"]), 2)
        self.assertEqual(len(result["problems"]), 2)
        self.assertIn("layers[0]", result["problems"][0])
        self.assertIn("sha256:" + "0" * 64, result["problems"][1])

    def test_rejects_invalid_blobs_argument(self):
        with self.assertRaisesRegex(ValidationError, "blobs must be a mapping"):
            validate_manifest(make_manifest(), blobs=[b"x"])
        with self.assertRaisesRegex(ValidationError, "blob key must be"):
            validate_manifest(make_manifest(), blobs={"sha256:abc": b"x"})
        with self.assertRaisesRegex(ValidationError, "blob data must be bytes"):
            validate_manifest(make_manifest(), blobs={sha256_digest(b"x"): "x"})


class CompareDigestsTests(unittest.TestCase):
    def test_manifest_shaped_inventory_matches(self):
        manifest = make_manifest()
        inventory = {
            "config": sha256_digest(CONFIG),
            "layers": [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)],
        }
        result = compare_digests(json.dumps(manifest), json.dumps(inventory))
        self.assertTrue(result["match"])
        self.assertEqual(result["config"]["status"], "match")
        self.assertEqual(
            result["counts"],
            {
                "manifest_layers": 2,
                "inventory_layers": 2,
                "matched": 2,
                "missing": 0,
                "extra": 0,
            },
        )
        self.assertEqual(result["problems"], [])

    def test_flat_inventory_matches(self):
        manifest = make_manifest()
        inventory = {"blobs": [sha256_digest(LAYER_PLAIN), {"digest": sha256_digest(LAYER_GZIP), "size": 5}, sha256_digest(CONFIG)]}
        result = compare_digests(manifest, inventory)
        self.assertTrue(result["match"])
        self.assertEqual(result["config"]["inventory"], sha256_digest(CONFIG))
        self.assertTrue(compare_digests(manifest, [sha256_digest(CONFIG), sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)])["match"])

    def test_reports_missing_extra_and_config_mismatch(self):
        extra = sha256_digest(b"a blob from another manifest")
        inventory = {
            "config": extra,
            "layers": [sha256_digest(LAYER_PLAIN), extra],
        }
        result = compare_digests(make_manifest(), inventory)
        self.assertFalse(result["match"])
        self.assertEqual(result["config"]["status"], "mismatch")
        self.assertEqual(result["layers"]["missing"], [sha256_digest(LAYER_GZIP)])
        self.assertEqual(result["layers"]["extra"], [extra])
        self.assertEqual(result["layers"]["matched"], [sha256_digest(LAYER_PLAIN)])
        self.assertEqual(len(result["problems"]), 3)

    def test_missing_config_in_flat_inventory(self):
        result = compare_digests(
            make_manifest(), [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)]
        )
        self.assertFalse(result["match"])
        self.assertEqual(result["config"]["status"], "missing")

    def test_duplicate_layers_are_counted(self):
        manifest = make_manifest()
        manifest["layers"].append(copy.deepcopy(manifest["layers"][0]))
        result = compare_digests(manifest, [sha256_digest(CONFIG)] + [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)])
        self.assertFalse(result["match"])
        self.assertEqual(result["layers"]["missing"], [sha256_digest(LAYER_PLAIN)])

    def test_rejects_bad_inventory(self):
        cases = (
            ({"blobs": "x"}, "inventory.blobs"),
            (["md5:abc"], r"inventory\[0\]"),
            ({"config": "sha256:abc"}, "inventory.config"),
        )
        for inventory, message in cases:
            with self.subTest(inventory=inventory):
                with self.assertRaisesRegex(ValidationError, message):
                    compare_digests(make_manifest(), inventory)


class LayerReportTests(unittest.TestCase):
    def test_sizes_from_exported_blobs(self):
        annotations = {"org.opencontainers.image.uncompressed-size": "2048"}
        report = layer_report(make_manifest(annotations=annotations), blobs=exported_blobs())
        self.assertEqual(report["count"], 2)
        self.assertEqual(report["config"]["digest"], sha256_digest(CONFIG))
        first, second = report["layers"]
        self.assertEqual((first["index"], first["compressed_from"]), (0, "export"))
        self.assertEqual(first["size_compressed"], len(LAYER_PLAIN))
        self.assertEqual(first["size"], len(LAYER_PLAIN))
        self.assertIsNone(first["size_uncompressed"])
        self.assertEqual(second["size_compressed"], len(LAYER_GZIP))
        self.assertEqual(second["size_uncompressed"], 2048)
        self.assertEqual(second["uncompressed_from"], "annotation")
        self.assertEqual(report["total_size_compressed"], len(LAYER_PLAIN) + len(LAYER_GZIP))
        self.assertEqual(report["total_size_uncompressed"], 2048)
        self.assertEqual((report["compressed_known"], report["uncompressed_known"]), (2, 1))

    def test_gzip_trailer_gives_uncompressed_size(self):
        report = layer_report(make_manifest(), blobs=exported_blobs())
        second = report["layers"][1]
        self.assertEqual(second["size_uncompressed"], len(LAYER_UNCOMPRESSED))
        self.assertEqual(second["uncompressed_from"], "gzip-trailer")
        self.assertIsNone(report["layers"][0]["size_uncompressed"])

    def test_without_export_uses_descriptor_sizes(self):
        report = layer_report(make_manifest())
        self.assertTrue(all(layer["compressed_from"] == "manifest" for layer in report["layers"]))
        self.assertIsNone(report["layers"][1]["size_uncompressed"])
        self.assertEqual(report["total_size_uncompressed"], 0)
        self.assertEqual(report["uncompressed_known"], 0)
        self.assertEqual(report["total_size_compressed"], len(LAYER_PLAIN) + len(LAYER_GZIP))

    def test_reports_size_discrepancy(self):
        manifest = make_manifest()
        manifest["layers"][0]["size"] = len(LAYER_PLAIN) + 1
        report = layer_report(manifest, blobs=exported_blobs())
        self.assertEqual(len(report["problems"]), 1)
        self.assertIn("layers[0]", report["problems"][0])
        self.assertEqual(report["layers"][0]["size_compressed"], len(LAYER_PLAIN))

    def test_rejects_bad_uncompressed_annotation(self):
        with self.assertRaisesRegex(ValidationError, "uncompressed-size"):
            layer_report(make_manifest(annotations={"org.opencontainers.image.uncompressed-size": "big"}))
        with self.assertRaisesRegex(ValidationError, "non-negative integer"):
            layer_report(make_manifest(annotations={"org.opencontainers.image.uncompressed-size": -7}))

    def test_truncated_gzip_blob_does_not_report_a_bogus_isize(self):
        truncated = LAYER_GZIP[:-2]
        manifest = make_manifest()
        manifest["layers"][1]["digest"] = sha256_digest(truncated)
        manifest["layers"][1]["size"] = len(truncated)
        report = layer_report(manifest, blobs={sha256_digest(truncated): truncated})
        second = report["layers"][1]
        self.assertIsNone(second["size_uncompressed"])
        self.assertIsNone(second["uncompressed_from"])

    def test_multimember_gzip_blob_does_not_report_last_member_isize(self):
        multi = gzip.compress(b"first") + gzip.compress(b"second")
        manifest = make_manifest()
        manifest["layers"][1]["digest"] = sha256_digest(multi)
        manifest["layers"][1]["size"] = len(multi)
        report = layer_report(manifest, blobs={sha256_digest(multi): multi})
        self.assertIsNone(report["layers"][1]["size_uncompressed"])


class ExplainManifestTests(unittest.TestCase):
    def test_explains_verified_manifest_and_layers(self):
        result = explain_manifest(make_manifest(), blobs=exported_blobs())
        self.assertIn("2 layer(s)", result["summary"])
        self.assertEqual(result["facts"]["verified"], 3)
        self.assertEqual(result["facts"]["mismatch"], 0)
        self.assertEqual(result["facts"]["not_exported"], 0)
        self.assertEqual([item["code"] for item in result["layers"]],
                         ["layer_digest_verified", "layer_digest_verified"])
        self.assertEqual(result["reason_codes"], ["all_digests_verified"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result, explain_manifest(make_manifest(), blobs=exported_blobs()))

    def test_explains_mismatch_and_not_exported(self):
        blobs = exported_blobs()
        bad = sha256_digest(LAYER_PLAIN)
        blobs[bad] = b"tampered"
        del blobs[sha256_digest(LAYER_GZIP)]
        result = explain_manifest(make_manifest(), blobs=blobs)
        self.assertEqual(result["layers"][0]["code"], "layer_digest_mismatch")
        self.assertEqual(result["layers"][1]["code"], "layer_not_exported")
        self.assertIn("digest_mismatch", result["reason_codes"])
        self.assertIn("blobs_not_exported", result["reason_codes"])
        self.assertTrue(any(line.startswith("problem: ") for line in result["lines"]))

    def test_explains_inventory_comparison(self):
        full = {"config": sha256_digest(CONFIG),
                "layers": [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)]}
        result = explain_manifest(make_manifest(), inventory=full)
        self.assertTrue(result["facts"]["inventory_match"])
        self.assertIn("inventory_match", result["reason_codes"])
        partial = {"config": sha256_digest(CONFIG), "layers": [sha256_digest(LAYER_PLAIN)]}
        result = explain_manifest(make_manifest(), inventory=partial)
        self.assertFalse(result["facts"]["inventory_match"])
        self.assertIn("inventory_mismatch", result["reason_codes"])

    def test_explains_sizes_from_layer_report(self):
        result = explain_manifest(make_manifest(), blobs=exported_blobs())
        gzip_layer = result["layers"][1]
        self.assertEqual(gzip_layer["size_uncompressed"], len(LAYER_UNCOMPRESSED))
        self.assertEqual(gzip_layer["size_compressed"], len(LAYER_GZIP))

    def test_rejects_invalid_manifest(self):
        bad = make_manifest()
        bad["schemaVersion"] = 1
        with self.assertRaises(ValidationError):
            explain_manifest(bad)


class ClassifyManifestTests(unittest.TestCase):
    def test_classifies_manifest_config_and_layers(self):
        result = classify_manifest(make_manifest())
        self.assertEqual(result["manifest"]["class"], "oci-image-manifest")
        self.assertEqual(result["manifest"]["media_type"], MANIFEST_MEDIA_TYPE)
        self.assertEqual(result["config"]["class"], "config")
        self.assertEqual(
            [layer["class"] for layer in result["layers"]], ["plain", "gzip"]
        )
        self.assertEqual(
            result["classes"],
            {"config": 1, "gzip": 1, "plain": 1, "unknown": 0},
        )
        self.assertEqual(
            result["counts"],
            {"entries": 3, "layers": 2, "known": 3, "unknown": 0},
        )

    def test_docker_media_types_are_known(self):
        manifest = make_manifest(
            media_type="application/vnd.docker.distribution.manifest.v2+json"
        )
        manifest["config"]["mediaType"] = (
            "application/vnd.docker.container.image.v1+json"
        )
        manifest["layers"][0]["mediaType"] = (
            "application/vnd.docker.image.rootfs.diff.tar"
        )
        manifest["layers"][1]["mediaType"] = (
            "application/vnd.docker.image.rootfs.diff.tar.gzip"
        )
        result = classify_manifest(manifest)
        self.assertEqual(result["manifest"]["class"], "docker-image-manifest")
        self.assertEqual(result["config"]["class"], "config")
        self.assertEqual(
            [layer["class"] for layer in result["layers"]], ["plain", "gzip"]
        )

    def test_unknown_media_types_are_counted(self):
        manifest = make_manifest()
        manifest["layers"][0]["mediaType"] = (
            "application/vnd.oci.image.layer.v1.tar+zstd"
        )
        del manifest["layers"][1]["mediaType"]
        manifest["config"]["mediaType"] = "application/octet-stream"
        result = classify_manifest(manifest)
        self.assertEqual(
            [layer["class"] for layer in result["layers"]],
            ["unknown", "unknown"],
        )
        self.assertEqual(result["config"]["class"], "unknown")
        self.assertEqual(result["classes"]["unknown"], 3)
        self.assertEqual(result["counts"]["known"], 0)

    def test_deterministic_and_validates(self):
        self.assertEqual(
            classify_manifest(make_manifest()), classify_manifest(make_manifest())
        )
        bad = make_manifest()
        bad["schemaVersion"] = 1
        with self.assertRaises(ValidationError):
            classify_manifest(bad)


class IndexManifestTests(unittest.TestCase):
    def test_indexes_config_and_layers_by_digest(self):
        result = index_manifest(make_manifest())
        config = result["config"]
        self.assertEqual(
            (config["position"], config["digest"]),
            (0, sha256_digest(CONFIG)),
        )
        self.assertEqual([layer["position"] for layer in result["layers"]], [0, 1])
        self.assertEqual(
            result["digests"],
            sorted(
                [sha256_digest(CONFIG), sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)]
            ),
        )
        self.assertEqual(list(result["by_digest"]), sorted(result["by_digest"]))
        entry = result["by_digest"][sha256_digest(LAYER_GZIP)][0]
        self.assertEqual((entry["role"], entry["position"]), ("layer", 1))
        self.assertEqual(entry["media_type"], GZIP_MEDIA_TYPE)
        self.assertEqual(entry["size"], len(LAYER_GZIP))
        self.assertEqual(result["duplicates"], [])
        self.assertEqual(
            result["counts"],
            {"config": 1, "layers": 2, "entries": 3, "unique_digests": 3},
        )

    def test_duplicate_digests_keep_every_position(self):
        manifest = make_manifest()
        manifest["layers"].append(copy.deepcopy(manifest["layers"][0]))
        result = index_manifest(manifest)
        digest = sha256_digest(LAYER_PLAIN)
        self.assertEqual(result["duplicates"], [digest])
        self.assertEqual(
            [entry["position"] for entry in result["by_digest"][digest]], [0, 2]
        )
        self.assertEqual(result["counts"]["unique_digests"], 3)

    def test_deterministic_and_validates(self):
        self.assertEqual(index_manifest(make_manifest()), index_manifest(make_manifest()))
        with self.assertRaises(ValidationError):
            index_manifest({"schemaVersion": 2})


class TrackManifestTests(unittest.TestCase):
    def test_identical_manifests_do_not_change(self):
        result = track_manifest(make_manifest(), make_manifest())
        self.assertFalse(result["changed"])
        self.assertEqual(
            result["layers"],
            {"added": [], "removed": [], "reordered": [], "media_type_changed": []},
        )
        self.assertFalse(result["config"]["changed"])
        self.assertFalse(result["media_type"]["changed"])
        self.assertEqual(result["problems"], [])

    def test_added_reordered_and_config_change(self):
        previous = make_manifest()
        current = make_manifest()
        current["layers"].reverse()
        extra = {
            "mediaType": PLAIN_MEDIA_TYPE,
            "digest": sha256_digest(b"new layer"),
            "size": 9,
        }
        current["layers"].append(extra)
        current["config"]["digest"] = sha256_digest(b"other config")
        result = track_manifest(previous, current)
        self.assertTrue(result["changed"])
        self.assertTrue(result["config"]["changed"])
        self.assertEqual(result["layers"]["added"], [sha256_digest(b"new layer")])
        self.assertEqual(result["layers"]["removed"], [])
        self.assertEqual(
            sorted(item["digest"] for item in result["layers"]["reordered"]),
            sorted([sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)]),
        )
        positions = {
            item["digest"]: (item["previous_position"], item["current_position"])
            for item in result["layers"]["reordered"]
        }
        self.assertEqual(
            positions[sha256_digest(LAYER_PLAIN)], (0, 1)
        )
        self.assertEqual(result["counts"]["reordered"], 2)
        self.assertTrue(any("config" in problem for problem in result["problems"]))

    def test_removed_layer_and_manifest_media_type_change(self):
        previous = make_manifest()
        current = make_manifest(
            media_type="application/vnd.docker.distribution.manifest.v2+json"
        )
        removed = current["layers"].pop()
        result = track_manifest(previous, current)
        self.assertTrue(result["media_type"]["changed"])
        self.assertEqual(result["layers"]["removed"], [removed["digest"]])
        self.assertEqual(result["layers"]["added"], [])
        self.assertEqual(result["counts"]["previous_layers"], 2)
        self.assertEqual(result["counts"]["current_layers"], 1)

    def test_layer_media_type_change(self):
        previous = make_manifest()
        current = make_manifest()
        current["layers"][0]["mediaType"] = GZIP_MEDIA_TYPE
        result = track_manifest(previous, current)
        self.assertEqual(
            result["layers"]["media_type_changed"],
            [
                {
                    "digest": sha256_digest(LAYER_PLAIN),
                    "previous": PLAIN_MEDIA_TYPE,
                    "current": GZIP_MEDIA_TYPE,
                }
            ],
        )

    def test_deterministic_and_validates(self):
        self.assertEqual(
            track_manifest(make_manifest(), make_manifest()),
            track_manifest(make_manifest(), make_manifest()),
        )
        with self.assertRaises(ValidationError):
            track_manifest(make_manifest(), "not a manifest")


class ExportManifestTests(unittest.TestCase):
    def test_json_export_is_deterministic(self):
        text = export_manifest(make_manifest())
        self.assertEqual(text, export_manifest(make_manifest()))
        payload = json.loads(text)
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(payload["media_type"], MANIFEST_MEDIA_TYPE)
        self.assertEqual(payload["config"]["digest"], sha256_digest(CONFIG))
        self.assertEqual(
            [layer["digest"] for layer in payload["layers"]],
            [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)],
        )
        self.assertEqual(text, json.dumps(payload, sort_keys=True))

    def test_jsonl_config_first_then_layers_in_order(self):
        text = export_manifest(make_manifest(), fmt="jsonl")
        self.assertTrue(text.endswith("\n"))
        entries = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(
            [entry["role"] for entry in entries], ["config", "layer", "layer"]
        )
        self.assertEqual([entry["position"] for entry in entries], [0, 0, 1])
        self.assertEqual(entries[0]["digest"], sha256_digest(CONFIG))
        self.assertEqual(
            [entry["digest"] for entry in entries[1:]],
            [sha256_digest(LAYER_PLAIN), sha256_digest(LAYER_GZIP)],
        )
        self.assertEqual(text, export_manifest(make_manifest(), fmt="jsonl"))

    def test_rejects_unknown_format(self):
        for fmt in ("xml", "JSON", "", None, 3):
            with self.subTest(fmt=fmt):
                with self.assertRaisesRegex(ValidationError, "fmt must be"):
                    export_manifest(make_manifest(), fmt=fmt)

    def test_rejects_unserialisable_annotations(self):
        manifest = make_manifest(annotations={"custom": object()})
        with self.assertRaisesRegex(ValidationError, "serial"):
            export_manifest(manifest)


class OfflineTests(unittest.TestCase):
    def test_no_socket_is_opened(self):
        manifest = make_manifest()
        with patch("socket.socket", side_effect=AssertionError("network access")):
            validate_manifest(manifest, blobs=exported_blobs())
            compare_digests(manifest, {"config": sha256_digest(CONFIG), "layers": []})
            layer_report(manifest, blobs=exported_blobs())


if __name__ == "__main__":
    unittest.main()
