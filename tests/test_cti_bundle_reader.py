"""Tests for the offline CTI bundle readers (ETAPA 004 / T002).

Every fixture is operator-supplied JSON held in memory (or written to a temp
file opened read-only).  No test touches a network, a database, PyMISP or a
subprocess.  The suite works with the ``cti_bundle_model`` contract imported
through the reader module and with the pre-integration fallbacks if the model
has not landed yet.
"""

from __future__ import annotations

import copy
import inspect
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import cti_bundle_reader as reader
from garbage_intel.cti_bundle_reader import CtiBundle, CtiLimitError


def codes(messages: list[str]) -> set[str]:
    """Reason codes of contract-shaped ``CODE: detail`` strings."""

    return {text.split(":", 1)[0] for text in messages}


def stix_bundle() -> dict:
    return {
        "type": "bundle",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--alpha",
                "created": "2026-01-01T00:00:00Z",
                "pattern": "[ipv4-addr:value = '198.51.100.7']",
                "pattern_type": "stix",
                "labels": ["malicious-activity"],
            },
            {
                "type": "malware",
                "id": "malware--beta",
                "name": "Example RAT",
            },
            {
                "type": "relationship",
                "id": "relationship--gamma",
                "relationship_type": "indicates",
                "source_ref": "indicator--alpha",
                "target_ref": "malware--beta",
            },
        ],
        "sha256": "a" * 64,
    }


def misp_event() -> dict:
    return {
        "Event": {
            "uuid": "misp-event-1",
            "id": "7",
            "info": "credential phishing",
            "date": "2026-01-02",
            "published": True,
            "Attribute": [
                {
                    "uuid": "attr-1",
                    "type": "domain",
                    "category": "Network activity",
                    "value": "evil.example",
                    "to_ids": True,
                },
                {"uuid": "attr-2", "type": "ip-src", "value": "203.0.113.9"},
            ],
            "Object": [
                {
                    "uuid": "misp-object-1",
                    "name": "file",
                    "Attribute": [
                        {"uuid": "attr-3", "type": "filename", "value": "invoice.exe"}
                    ],
                }
            ],
            "Tag": [{"id": 1, "name": "tlp:white"}],
        }
    }


def opencti_export() -> dict:
    return {
        "data": {
            "entities": {
                "edges": [
                    {
                        "node": {
                            "entity_type": "Indicator",
                            "standard_id": "indicator--opencti-1",
                            "name": "evil.example",
                            "x_opencti_score": 85,
                        }
                    },
                    {
                        "node": {
                            "entity_type": "Malware",
                            "x_opencti_id": "malware--opencti-2",
                            "name": "Example RAT",
                        }
                    },
                ]
            }
        }
    }


class StixReaderTests(unittest.TestCase):
    def test_read_stix_bundle_emits_objects_with_field_provenance(self):
        result = reader.read_stix_bundle(stix_bundle())

        self.assertTrue(result.valid)
        self.assertEqual(result.format, "stix")
        self.assertEqual(len(result.objects), 3)
        self.assertIsInstance(result, CtiBundle)
        self.assertIs(result.bundle, result)
        provenance = result.provenance["objects[0]"]
        self.assertEqual(provenance["type"], "$.objects[0].type")
        self.assertEqual(provenance["id"], "$.objects[0].id")
        self.assertEqual(provenance["pattern"], "$.objects[0].pattern")
        self.assertEqual(
            result.provenance["objects[2]"]["source_ref"],
            "$.objects[2].source_ref",
        )

    def test_result_exposes_contract_views_and_json(self):
        result = reader.read_stix_bundle(stix_bundle())
        payload = result.as_dict()

        self.assertTrue(payload["valid"])
        self.assertEqual(payload["totals"]["objects"], 3)
        self.assertEqual(payload["bundle"]["objects"], result.objects)
        self.assertEqual(payload["reason_codes"], sorted(result.reason_codes))
        self.assertEqual(payload, json.loads(json.dumps(payload)))
        self.assertIn("issues", result)
        self.assertEqual(result.get("missing", "default"), "default")

    def test_json_text_bytes_and_readonly_path_are_supported(self):
        text = json.dumps(stix_bundle())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bundle.json"
            path.write_text(text, encoding="utf-8")
            from_text = reader.read_stix_bundle(text)
            from_bytes = reader.read_stix_bundle(text.encode("utf-8"))
            from_path = reader.read_stix_bundle(path)

        self.assertEqual([o["id"] for o in from_text.objects], [o["id"] for o in from_path.objects])
        self.assertEqual(from_text.objects, from_bytes.objects)
        self.assertEqual(from_path.provenance, from_text.provenance)
        self.assertEqual(from_path.source_label, "bundle.json")

    def test_input_is_never_mutated(self):
        source = stix_bundle()
        original = copy.deepcopy(source)
        reader.read_stix_bundle(source)
        self.assertEqual(source, original)

    def test_malformed_objects_become_reason_coded_issues(self):
        payload = stix_bundle()
        payload["objects"].extend([{"labels": ["no-type"]}, "not-an-object", 17])
        result = reader.read_stix_bundle(payload)

        self.assertFalse(result.valid)
        self.assertEqual(codes(result.issues), {"FIELD_MISSING", "OBJECT_NOT_MAPPING"})
        self.assertEqual(len(result.objects), 3)
        self.assertTrue(
            any(text.startswith("OBJECT_NOT_MAPPING: $.objects[4]:") for text in result.issues)
        )

    def test_unknown_and_custom_types_are_notes(self):
        payload = {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {"type": "mystery-object", "id": "mystery--1"},
                {"type": "x-acme-finding", "id": "x-acme-finding--1"},
            ],
        }
        result = reader.read_stix_bundle(payload)

        self.assertTrue(result.valid)
        self.assertIn("UNKNOWN_STIX_TYPE", codes(result.notes))
        self.assertIn("CUSTOM_STIX_TYPE", codes(result.notes))
        self.assertEqual(len(result.objects), 2)

    def test_person_and_username_fields_are_withheld(self):
        payload = stix_bundle()
        payload["objects"][0].update(
            {
                "creator": "alice",
                "username": "alice",
                "email": "alice@example.com",
                "extensions": {"created_by": "bob", "score": 3},
            }
        )
        result = reader.read_stix_bundle(payload)
        emitted = json.dumps(result.objects, sort_keys=True)

        for secret in ("alice", "bob", "alice@example.com", "created_by"):
            self.assertNotIn(secret, emitted)
        self.assertIn("PERSON_FIELD_DROPPED", codes(result.notes))

    def test_qualified_and_obfuscated_person_keys_are_withheld(self):
        payload = stix_bundle()
        item = payload["objects"][0]
        item["extensions"] = {
            "author": "alice",
            "auth\u200bor": "bob",
            "firstName": "carol",
            " user name ": "dave",
            "nested": {"owner": "erin", "e-mail": "frank@example.com"},
            "keep": "safe",
        }
        item["external_references"] = [
            {"author_name": "grace", "source_name": "capec"}
        ]

        result = reader.read_stix_bundle(payload)
        rendered = json.dumps(result.as_dict(), ensure_ascii=False)

        for secret in (
            "alice", "bob", "carol", "dave", "erin", "frank@example.com",
            "grace",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, rendered)
        self.assertIn("safe", rendered)
        self.assertIn("capec", rendered)
        self.assertIn("PERSON_FIELD_DROPPED", codes(result.notes))
        self.assertTrue(result.valid)

    def test_individual_identity_name_is_withheld(self):
        payload = {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {
                    "type": "identity",
                    "id": "identity--person",
                    "identity_class": "individual",
                    "name": "Jane Doe",
                }
            ],
        }
        result = reader.read_stix_bundle(payload)
        self.assertNotIn("Jane Doe", json.dumps(result.objects))
        self.assertIn("PERSON_FIELD_DROPPED", codes(result.notes))

    def test_relationship_references_are_checked_without_guessing(self):
        payload = {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {"type": "indicator", "id": "indicator--a"},
                {"type": "relationship", "id": "relationship--a", "source_ref": "indicator--a"},
                {
                    "type": "relationship",
                    "id": "relationship--b",
                    "source_ref": "indicator--a",
                    "target_ref": "malware--missing",
                },
            ],
        }
        result = reader.read_stix_bundle(payload)
        self.assertIn("RELATIONSHIP_REF_MISSING", codes(result.issues))
        self.assertIn("RELATIONSHIP_TARGET_UNRESOLVED", codes(result.notes))

    def test_relationship_cycle_is_reported_bounded(self):
        payload = {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {"type": "indicator", "id": "indicator--a"},
                {"type": "indicator", "id": "indicator--b"},
                {
                    "type": "relationship",
                    "id": "relationship--a",
                    "source_ref": "indicator--a",
                    "target_ref": "indicator--b",
                },
                {
                    "type": "relationship",
                    "id": "relationship--b",
                    "source_ref": "indicator--b",
                    "target_ref": "indicator--a",
                },
            ],
        }
        result = reader.read_stix_bundle(payload)
        self.assertIn("RELATIONSHIP_CYCLE_DETECTED", codes(result.notes))

    def test_declared_digests_and_collections_keep_provenance(self):
        payload = stix_bundle()
        payload["collections"] = {
            "campaign-a": [
                {"type": "malware", "id": "malware--collection", "name": "采集"}
            ]
        }
        result = reader.read_stix_bundle(payload)

        self.assertEqual(result.declared_digests["sha256"], "a" * 64)
        self.assertEqual(
            result.provenance["declared_digests"]["sha256"], "$.sha256"
        )
        self.assertIn("campaign-a", result.collections)
        self.assertEqual(len(result.collections["campaign-a"]), 1)
        self.assertIn("collections.campaign-a[0]", result.provenance)

    def test_key_order_does_not_change_output(self):
        source = stix_bundle()
        reordered = {
            "spec_version": source["spec_version"],
            "sha256": source["sha256"],
            "objects": [dict(reversed(list(item.items()))) for item in source["objects"]],
            "type": source["type"],
        }
        first = reader.read_stix_bundle(source).as_dict()
        second = reader.read_stix_bundle(reordered).as_dict()
        self.assertEqual(first, second)


class MispReaderTests(unittest.TestCase):
    def test_misp_event_export_creates_event_attribute_object_and_tag_records(self):
        result = reader.read_misp_export(misp_event())

        self.assertTrue(result.valid)
        self.assertEqual(result.format, "misp")
        self.assertEqual(
            [row["type"] for row in result.objects],
            [
                "misp-event",
                "misp-attribute",
                "misp-attribute",
                "misp-object",
                "misp-attribute",
                "misp-tag",
            ],
        )
        attributes = [row for row in result.objects if row["type"] == "misp-attribute"]
        self.assertEqual(attributes[0]["attribute_type"], "domain")
        self.assertEqual(attributes[0]["value"], "evil.example")
        self.assertEqual(attributes[0]["event_uuid"], "misp-event-1")
        self.assertEqual(attributes[-1]["object_uuid"], "misp-object-1")

    def test_misp_provenance_points_to_declared_paths(self):
        result = reader.read_misp_export(misp_event())
        attribute = result.provenance["events[0].attributes[0]"]

        self.assertEqual(attribute["value"], "$.Event.Attribute[0].value")
        self.assertEqual(attribute["attribute_type"], "$.Event.Attribute[0].type")
        self.assertEqual(attribute["event_uuid"], "$.Event.uuid")
        self.assertEqual(
            result.provenance["events[0].objects[0].attributes[0]"]["object_uuid"],
            "$.Event.Object[0].uuid",
        )

    def test_misp_events_wrapper_and_array_forms(self):
        single = misp_event()["Event"]
        wrapped = reader.read_misp_export({"events": [{"Event": single}]})
        array = reader.read_misp_export([{"Event": single}])

        self.assertEqual(wrapped.objects, array.objects)
        self.assertEqual(wrapped.objects, reader.read_misp_export(misp_event()).objects)

    def test_malformed_misp_attributes_are_issues(self):
        payload = misp_event()
        payload["Event"]["Attribute"].append("broken")
        payload["Event"]["Tag"].append(9)
        result = reader.read_misp_export(payload)

        self.assertFalse(result.valid)
        self.assertIn("ATTRIBUTE_INVALID", codes(result.issues))
        self.assertIn("TAG_INVALID", codes(result.issues))


class OpenCtiReaderTests(unittest.TestCase):
    def test_opencti_graphql_edges_are_normalised_with_provenance(self):
        result = reader.read_opencti_export(opencti_export())

        self.assertTrue(result.valid)
        self.assertEqual(result.format, "opencti")
        self.assertEqual([row["type"] for row in result.objects], ["Indicator", "Malware"])
        self.assertEqual(result.objects[0]["id"], "indicator--opencti-1")
        self.assertEqual(
            result.provenance["entities[0]"]["id"],
            "$.data.entities.edges[0].node.standard_id",
        )
        self.assertIn("Indicator", result.collections)

    def test_bare_entity_is_kept_with_other_graphql_containers(self):
        payload = {
            "data": {
                "aaa": {
                    "edges": [
                        {
                            "node": {
                                "entity_type": "Indicator",
                                "standard_id": "indicator--1",
                            }
                        }
                    ]
                },
                "zzz": {
                    "entity_type": "Malware",
                    "standard_id": "malware--2",
                },
            }
        }

        result = reader.read_opencti_export(payload)

        self.assertEqual(
            [row.get("id") for row in result.objects],
            ["indicator--1", "malware--2"],
        )
        self.assertIn("Malware", result.collections)
        self.assertIn("entities[1]", result.provenance)

    def test_opencti_stix_bundle_uses_stix_normaliser(self):
        payload = stix_bundle()
        payload["objects"][0]["x_opencti_id"] = "indicator--opencti-1"
        result = reader.read_opencti_export(payload)

        self.assertEqual(result.format, "opencti")
        self.assertEqual(len(result.objects), 3)
        self.assertIn("OPENCTI_STIX_BUNDLE", codes(result.notes))
        self.assertIn("objects[0]", result.provenance)

    def test_opencti_entity_without_type_is_an_issue(self):
        result = reader.read_opencti_export({"data": {"entities": [{"name": "x"}]}})
        self.assertIn("ENTITY_TYPE_MISSING", codes(result.issues))
        self.assertEqual(result.objects, [])

    def test_format_detection_and_dispatch(self):
        self.assertEqual(reader.detect_format(stix_bundle()), "stix")
        self.assertEqual(reader.detect_format(misp_event()), "misp")
        self.assertEqual(reader.detect_format(opencti_export()), "opencti")

        dispatched = reader.read_bundle(opencti_export())
        self.assertEqual(dispatched.objects, reader.read_opencti_export(opencti_export()).objects)
        self.assertIs(reader.read_stix, reader.read_stix_bundle)
        self.assertIs(reader.read_misp, reader.read_misp_export)
        self.assertIs(reader.read_opencti, reader.read_opencti_export)

    def test_declared_format_mismatch_is_a_note(self):
        result = reader.read_misp_export(stix_bundle())
        self.assertIn("FORMAT_MISMATCH", codes(result.notes))


class LimitAndNegativeTests(unittest.TestCase):
    def test_oversized_text_raises_cti_limit_error(self):
        oversized = " " * (reader.MAX_BYTES + 1)
        with self.assertRaises(CtiLimitError) as context:
            reader.read_stix_bundle(oversized)
        self.assertGreater(context.exception.value, context.exception.limit)

    def test_oversized_file_is_rejected_before_reading(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "huge.json"
            with path.open("wb") as handle:
                handle.truncate(reader.MAX_BYTES + 1)
            with self.assertRaises(CtiLimitError):
                reader.read_stix_bundle(path)

    def test_object_count_is_bounded(self):
        payload = {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {"type": "indicator", "id": f"indicator--{index}"}
                for index in range(reader.MAX_OBJECTS + 1)
            ],
        }
        with self.assertRaises(CtiLimitError) as context:
            reader.read_stix_bundle(payload)
        self.assertEqual(context.exception.kind, "objects")
        self.assertEqual(context.exception.limit, reader.MAX_OBJECTS)

    def test_nesting_is_bounded_for_mapping_and_text_sources(self):
        payload = {"type": "bundle", "objects": []}
        cursor: list = payload["objects"]
        for _ in range(reader.MAX_NESTING + 2):
            nested: list = []
            cursor.append(nested)
            cursor = nested
        with self.assertRaises(CtiLimitError):
            reader.read_stix_bundle(payload)

        text = "[" * (reader.MAX_NESTING + 4) + "]" * (reader.MAX_NESTING + 4)
        with self.assertRaises(CtiLimitError):
            reader.read_stix_bundle(text)

    def test_invalid_argument_types_fail_closed(self):
        for value in (123, None, object(), 4.5):
            with self.subTest(value=type(value).__name__), self.assertRaises(TypeError):
                reader.read_stix_bundle(value)
        with self.assertRaises(ValueError):
            reader.read_bundle(stix_bundle(), format="csv")

    def test_malformed_json_becomes_an_issue(self):
        result = reader.read_stix_bundle("{not json")
        self.assertFalse(result.valid)
        self.assertIn("JSON_INVALID", codes(result.issues))
        self.assertEqual(result.objects, [])

    def test_set_values_are_counted_by_source_bounds(self):
        self.assertEqual(reader._depth({"s": frozenset({frozenset({"x"})})}), 3)
        self.assertEqual(reader._depth({"s": set(range(50))}), 2)
        self.assertGreater(
            reader._estimated_bytes({"s": set(f"v{i:05d}" for i in range(500))}),
            1_000,
        )

    def test_caller_copy_hooks_are_never_invoked(self):
        calls: list[str] = []

        class Hostile:
            def __deepcopy__(self, memo):
                calls.append("deepcopy")
                return "HOOK-RAN"

        payload = stix_bundle()
        payload["objects"][0]["extensions"] = {"x": Hostile()}

        result = reader.read_stix_bundle(payload)

        self.assertEqual(calls, [])
        self.assertNotIn("HOOK-RAN", json.dumps(result.as_dict()))

    @unittest.skipIf(
        os.name == "nt",
        "Windows has no POSIX symlink swap semantics to reproduce here",
    )
    def test_symlink_swap_during_read_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            outside = os.path.join(folder, "outside.json")
            with open(outside, "w", encoding="utf-8") as handle:
                json.dump(stix_bundle(), handle)
            link = os.path.join(folder, "bundle.json")
            os.symlink(outside, link)

            with mock.patch.object(reader.os.path, "islink", return_value=False):
                with self.assertRaises(ValueError) as caught:
                    reader.read_stix_bundle(link)

        self.assertEqual(
            str(caught.exception).split(":", 1)[0], "SOURCE_PATH_INVALID"
        )

    def test_non_finite_numbers_are_field_type_issues(self):
        payload = {
            "type": "bundle",
            "objects": [
                {"type": "indicator", "id": "indicator--1", "confidence": float("inf")}
            ],
        }
        result = reader.read_stix_bundle(payload)
        self.assertIn("FIELD_TYPE_INVALID", codes(result.issues))
        self.assertNotIn("BUNDLE_COERCION_FAILED", codes(result.issues))

    def test_no_network_pymisp_or_subprocess_imports(self):
        source = inspect.getsource(reader)
        forbidden = re.compile(
            r"^\s*(?:from|import)\s+(pymisp|socket|subprocess|requests|urllib|http|ftplib)\b",
            re.MULTILINE | re.IGNORECASE,
        )
        self.assertIsNone(forbidden.search(source))
        self.assertNotIn(".connect(", source)
        self.assertNotIn("check_output(", source)


if __name__ == "__main__":
    unittest.main()
