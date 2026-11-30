"""Offline CTI comparison, change detection and correlation tests.

All fixtures are hand-crafted in memory: no socket is opened, no external tool
is invoked and no file outside the test process is read or written. Fixtures
intentionally include person data (names, e-mail addresses and identity
objects) to prove that none of it reaches a result.
"""

from __future__ import annotations

import copy
import json
import unittest

from garbage_intel.cti_bundle_compare import (
    MAX_COMPARE_ENTRIES,
    compare_cti_bundles,
    correlate_cti_records,
    detect_cti_changes,
)

IND_A = "11111111-1111-4111-8111-111111111111"
MAL_B = "22222222-2222-4222-8222-222222222222"
REL_C = "33333333-3333-4333-8333-333333333333"
SIGHT_D = "44444444-4444-4444-8444-444444444444"
EVENT_UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
EVENT_2 = "abababab-abab-4bab-8bab-abababababab"
ATTR_UUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
OBJ_UUID = "bcbcbcbc-bcbc-4cbc-8cbc-bcbcbcbcbcbc"
ENTITY_UUID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
OTHER_UUID = "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd"
PERSON_UUID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

INDICATOR = f"indicator--{IND_A}"
MALWARE = f"malware--{MAL_B}"
RELATIONSHIP = f"relationship--{REL_C}"
SIGHTING = f"sighting--{SIGHT_D}"
IDENTITY = f"identity--{PERSON_UUID}"


def stix(kind: str, uuid: str, **extra):
    return {"type": kind, "id": f"{kind}--{uuid}", "spec_version": "2.1", **extra}


def bundle(objects=None, collections=None, source=None):
    payload = {
        "objects": list(objects or []),
        "collections": {name: list(items) for name, items in (collections or {}).items()},
    }
    if source is not None:
        payload["source"] = source
    return payload


def misp_event(uuid=EVENT_UUID, attributes=(), objects=(), related=()):
    return {
        "Event": {
            "uuid": uuid,
            "info": "synthetic exercise",
            "Attribute": list(attributes),
            "Object": list(objects),
            "RelatedEvent": list(related),
        }
    }


def misp_attribute(uuid=ATTR_UUID, kind="domain-name", value="evil.example"):
    return {"uuid": uuid, "type": kind, "value": value, "to_ids": True}


def opencti(uuid=ENTITY_UUID, **extra):
    return {
        "id": uuid,
        "standard_id": f"domain-name--{uuid}",
        "entity_type": "Domain-Name",
        "value": "evil.example",
        **extra,
    }


def person():
    return {
        "type": "identity",
        "id": IDENTITY,
        "name": "Ana Pessoa",
        "email": "ana@example.com",
        "identity_class": "individual",
    }


def reasons(items):
    return {item["reason"] for item in items}


def all_reasons(result):
    return reasons(result["issues"])


def assert_no_people_data(test_case, result):
    rendered = json.dumps(result.as_dict(), ensure_ascii=False)
    for token in ("Ana Pessoa", "ana@example.com", "username", "password"):
        test_case.assertNotIn(token, rendered)


class CompareBundlesTests(unittest.TestCase):
    def test_reports_added_removed_and_changed_by_declared_stix_id(self):
        before = bundle(
            objects=[
                stix("indicator", IND_A, pattern="[domain-name:value = 'old.example']"),
                stix("malware", MAL_B, name="unchanged"),
            ]
        )
        after = bundle(
            objects=[
                stix("indicator", IND_A, pattern="[domain-name:value = 'new.example']"),
                stix("malware", MAL_B, name="unchanged"),
                stix("relationship", REL_C, relationship_type="indicates"),
            ]
        )
        result = compare_cti_bundles(before, after)
        self.assertTrue(result.valid)
        self.assertEqual(result["summary"]["verdict"], "changed")
        self.assertEqual([entry["key"] for entry in result["objects"]["added"]], [f"stix:{RELATIONSHIP}"])
        self.assertEqual(result["objects"]["removed"], [])
        self.assertEqual([entry["key"] for entry in result["objects"]["changed"]], [f"stix:{INDICATOR}"])
        self.assertEqual(
            reasons(result["objects"]["changed"]), {"OBJECT_CHANGED"}
        )
        self.assertEqual(result["totals"]["objects_added"], 1)
        self.assertEqual(result["totals"]["objects_changed"], 1)
        self.assertIsNone(result["objects"]["added"][0]["before"])
        self.assertIsNotNone(result["objects"]["added"][0]["after"])

    def test_reports_removed_object_with_before_fingerprint(self):
        before = bundle(objects=[stix("indicator", IND_A, pattern="old")])
        result = compare_cti_bundles(before, bundle())
        entry = result["objects"]["removed"][0]
        self.assertEqual(entry["reason"], "OBJECT_REMOVED")
        self.assertEqual(entry["key"], f"stix:{INDICATOR}")
        self.assertIsNotNone(entry["before"])
        self.assertIsNone(entry["after"])

    def test_content_identity_uses_exact_fingerprint(self):
        first = {"type": "indicator", "pattern": "[domain-name:value = 'a.example']"}
        second = {"pattern": "[domain-name:value = 'a.example']", "type": "indicator"}
        third = {"type": "indicator", "pattern": "[domain-name:value = 'b.example']"}
        result = compare_cti_bundles(bundle([first]), bundle([second, third]))
        self.assertEqual(result["objects"]["changed"], [])
        self.assertEqual(len(result["objects"]["added"]), 1)
        self.assertEqual(result["objects"]["added"][0]["identity"], "content")
        self.assertTrue(result["objects"]["added"][0]["key"].startswith("content:"))

    def test_collections_are_compared_by_stable_id(self):
        before = bundle(collections={"reports": [opencti(ENTITY_UUID)]})
        after = bundle(collections={"reports": [opencti(OTHER_UUID)]})
        result = compare_cti_bundles(before, after)
        groups = result["collections"]["reports"]
        self.assertEqual([entry["key"] for entry in groups["added"]], [f"opencti:{OTHER_UUID}"])
        self.assertEqual([entry["key"] for entry in groups["removed"]], [f"opencti:{ENTITY_UUID}"])
        self.assertEqual(reasons(groups["added"]), {"COLLECTION_ADDED"})
        self.assertEqual(result["totals"]["collections_added"], 1)

    def test_identical_bundles_are_unchanged(self):
        data = bundle(objects=[stix("indicator", IND_A, pattern="x")])
        result = compare_cti_bundles(data, copy.deepcopy(data))
        self.assertEqual(result["summary"]["verdict"], "unchanged")
        self.assertEqual(result["totals"]["entries_reported"], 0)
        self.assertEqual(result["issues"], [])

    def test_declared_id_with_different_content_still_matches(self):
        before = bundle(objects=[stix("indicator", IND_A, pattern="v1", description="first")])
        after = bundle(objects=[stix("indicator", IND_A, pattern="v2", description="second")])
        result = compare_cti_bundles(before, after)
        self.assertEqual(len(result["objects"]["changed"]), 1)
        self.assertEqual(result["objects"]["changed"][0]["id"], INDICATOR)
        self.assertEqual(result["objects"]["changed"][0]["identity"], "declared")

    def test_key_order_and_repeated_runs_do_not_change_output(self):
        first = bundle(objects=[stix("indicator", IND_A, pattern="a"), stix("malware", MAL_B, name="b")])
        second = bundle(objects=[stix("malware", MAL_B, name="b"), stix("indicator", IND_A, pattern="a")])
        self.assertEqual(
            compare_cti_bundles(first, second).as_dict(),
            compare_cti_bundles(second, first).as_dict(),
        )
        self.assertEqual(
            compare_cti_bundles(first, second).as_dict(),
            compare_cti_bundles(first, second).as_dict(),
        )

    def test_inputs_are_never_mutated(self):
        before = bundle(objects=[stix("indicator", IND_A, pattern="old")])
        after = bundle(objects=[stix("indicator", IND_A, pattern="new")])
        before_copy, after_copy = copy.deepcopy(before), copy.deepcopy(after)
        compare_cti_bundles(before, after)
        detect_cti_changes(before, after)
        correlate_cti_records(before)
        self.assertEqual(before, before_copy)
        self.assertEqual(after, after_copy)

    def test_entry_cap_keeps_totals_complete(self):
        before = bundle()
        after = bundle(objects=[stix("indicator", f"{index:08d}-1111-4111-8111-111111111111") for index in range(1, 8)])
        result = compare_cti_bundles(before, after, max_entries=3)
        self.assertEqual(len(result["objects"]["added"]), 3)
        self.assertEqual(result["totals"]["objects_added"], 7)
        self.assertIn("COMPARE_TRUNCATED", all_reasons(result))

    def test_duplicate_declared_id_becomes_an_issue(self):
        record = stix("indicator", IND_A, pattern="x")
        result = compare_cti_bundles(bundle([record, copy.deepcopy(record)]), bundle())
        self.assertFalse(result.valid)
        self.assertIn("OBJECT_DUPLICATE_ID", all_reasons(result))

    def test_invalid_argument_types_fail_closed(self):
        good = bundle()
        for bad in (None, 7, b"bytes", ["objects"]):
            with self.assertRaises((TypeError, ValueError)):
                compare_cti_bundles(bad, good)
        with self.assertRaises(TypeError):
            compare_cti_bundles(good, good, max_entries=True)
        with self.assertRaises(ValueError):
            compare_cti_bundles(good, good, max_entries=0)
        with self.assertRaises(ValueError):
            compare_cti_bundles(good, good, max_entries=MAX_COMPARE_ENTRIES + 1)

    def test_result_surface_and_no_guessed_identity_note(self):
        result = compare_cti_bundles(bundle(), bundle())
        self.assertIsInstance(result.valid, bool)
        self.assertIsInstance(result.issues, list)
        self.assertIsInstance(result.notes, list)
        self.assertIsInstance(result.totals, dict)
        self.assertIsInstance(result.as_dict(), dict)
        self.assertTrue(any("no fuzzy" in note for note in result.notes))


class DetectChangesTests(unittest.TestCase):
    def test_flat_before_after_verdicts_with_reason_codes(self):
        before = bundle(
            objects=[
                stix("indicator", IND_A, pattern="same"),
                stix("malware", MAL_B, name="same"),
            ]
        )
        after = bundle(
            objects=[
                stix("indicator", IND_A, pattern="same"),
                stix("relationship", REL_C, relationship_type="indicates"),
            ]
        )
        result = detect_cti_changes(before, after)
        self.assertTrue(result.valid)
        self.assertEqual(result["verdicts"]["overall"], "changed")
        by_key = {item["key"]: item for item in result["changes"]}
        self.assertEqual(by_key[f"stix:{INDICATOR}"]["verdict"], "unchanged")
        self.assertEqual(by_key[f"stix:{INDICATOR}"]["reason"], "OBJECT_UNCHANGED")
        self.assertEqual(by_key[f"stix:{MALWARE}"]["verdict"], "removed")
        self.assertEqual(by_key[f"stix:{MALWARE}"]["reason"], "OBJECT_REMOVED")
        self.assertEqual(by_key[f"stix:{RELATIONSHIP}"]["verdict"], "added")
        self.assertIsNone(by_key[f"stix:{MALWARE}"]["after"])
        self.assertIsNone(by_key[f"stix:{RELATIONSHIP}"]["before"])

    def test_no_guessed_identity_across_different_ids(self):
        other = f"indicator--{MAL_B}"
        before = bundle(objects=[stix("indicator", IND_A, pattern="[domain-name:value = 'x.example']")])
        after = bundle(objects=[stix("indicator", MAL_B, pattern="[domain-name:value = 'x.example']")])
        result = detect_cti_changes(before, after)
        by_key = {item["key"]: item["verdict"] for item in result["changes"]}
        self.assertEqual(by_key[f"stix:{INDICATOR}"], "removed")
        self.assertEqual(by_key[f"stix:{other}"], "added")
        self.assertEqual(result["totals"]["changed"], 0)

    def test_changed_verdicts_are_reported_before_unchanged(self):
        before = bundle(objects=[stix("indicator", IND_A, pattern="old")])
        after = bundle(objects=[stix("indicator", IND_A, pattern="new")])
        result = detect_cti_changes(before, after, max_entries=1)
        self.assertEqual(len(result["changes"]), 1)
        self.assertEqual(result["changes"][0]["verdict"], "changed")
        self.assertEqual(result["totals"]["verdicts_truncated"], 0)

    def test_totals_use_full_data_when_output_is_capped(self):
        before = bundle(objects=[stix("indicator", IND_A, pattern="x")])
        after = bundle(objects=[stix("indicator", MAL_B, pattern="y"), stix("indicator", REL_C, pattern="z")])
        result = detect_cti_changes(before, after, max_entries=1)
        self.assertEqual(result["totals"]["added"], 2)
        self.assertEqual(result["totals"]["removed"], 1)
        self.assertEqual(result["verdicts"]["objects"], "changed")

    def test_identical_snapshots_have_unchanged_verdicts(self):
        data = bundle(objects=[stix("indicator", IND_A, pattern="x")])
        result = detect_cti_changes(data, copy.deepcopy(data))
        self.assertEqual(result["verdicts"]["overall"], "unchanged")
        self.assertEqual(result["totals"]["unchanged"], 1)

    def test_collection_records_get_collection_verdicts(self):
        before = bundle(collections={"reports": [opencti(ENTITY_UUID)]})
        after = bundle(collections={"reports": [opencti(ENTITY_UUID, description="updated")]})
        result = detect_cti_changes(before, after)
        entry = [item for item in result["changes"] if item["category"] == "collection"][0]
        self.assertEqual(entry["reason"], "COLLECTION_CHANGED")
        self.assertEqual(result["verdicts"]["collections"], "changed")

    def test_invalid_options_fail_closed(self):
        good = bundle()
        with self.assertRaises(TypeError):
            detect_cti_changes(good, good, max_entries="1")
        with self.assertRaises((TypeError, ValueError)):
            detect_cti_changes(good, None)


class CorrelateRecordsTests(unittest.TestCase):
    def stix_bundle(self):
        return bundle(
            objects=[
                stix("indicator", IND_A, pattern="[domain-name:value = 'evil.example']"),
                stix("malware", MAL_B, name="Synthetic"),
                stix(
                    "relationship",
                    REL_C,
                    relationship_type="indicates",
                    source_ref=INDICATOR,
                    target_ref=MALWARE,
                ),
            ]
        )

    def test_stix_relationship_link_with_provenance(self):
        result = correlate_cti_records(self.stix_bundle())
        self.assertTrue(result.valid)
        links = [link for link in result["links"] if link["kind"] == "stix_relationship"]
        self.assertEqual(len(links), 1)
        link = links[0]
        self.assertEqual(link["from"], f"stix:{INDICATOR}")
        self.assertEqual(link["to"], f"stix:{MALWARE}")
        self.assertEqual(link["relationship_type"], "indicates")
        self.assertEqual(link["reason"], "STIX_RELATIONSHIP_PRESENT")
        self.assertEqual(link["field"], "relationship.source_ref->target_ref")
        self.assertEqual(link["provenance"]["scope"], "objects")
        self.assertEqual(link["provenance"]["key"], f"stix:{RELATIONSHIP}")
        self.assertEqual(link["provenance"]["format"], "stix")
        self.assertEqual(result["totals"]["links_by_kind"]["stix_relationship"], 1)

    def test_missing_stix_endpoint_is_reported_as_dangling(self):
        data = bundle(
            objects=[
                stix("relationship", REL_C, relationship_type="indicates", source_ref=INDICATOR, target_ref=MALWARE)
            ]
        )
        result = correlate_cti_records(data)
        self.assertFalse(result.valid)
        link = [item for item in result["links"] if item["kind"] == "stix_relationship"][0]
        self.assertIn(link["reason"], {"STIX_RELATIONSHIP_SOURCE_MISSING", "STIX_RELATIONSHIP_TARGET_MISSING"})
        self.assertEqual(result["totals"]["dangling"], 1)
        self.assertTrue(any(item["reason"] == link["reason"] for item in result["issues"]))

    def test_stix_sighting_and_object_refs_are_linked(self):
        data = bundle(
            objects=[
                stix("indicator", IND_A, pattern="x"),
                stix("malware", MAL_B, name="y"),
                stix("sighting", SIGHT_D, sighting_of_ref=INDICATOR, object_refs=[MALWARE]),
            ]
        )
        result = correlate_cti_records(data)
        kinds = {link["kind"] for link in result["links"]}
        self.assertIn("stix_ref", kinds)
        self.assertEqual(result["totals"]["links_by_kind"]["stix_ref"], 2)

    def test_misp_event_links_to_attributes_objects_and_related_events(self):
        data = bundle(
            objects=[
                misp_event(
                    EVENT_UUID,
                    attributes=[misp_attribute(ATTR_UUID)],
                    objects=[{"uuid": OBJ_UUID, "name": "synthetic-object"}],
                    related=[{"uuid": EVENT_2}],
                )
            ]
        )
        result = correlate_cti_records(data)
        by_kind = result["totals"]["links_by_kind"]
        self.assertEqual(by_kind["misp_event_attribute"], 1)
        self.assertEqual(by_kind["misp_event_object"], 1)
        self.assertEqual(by_kind["misp_related_event"], 1)
        attribute = [link for link in result["links"] if link["kind"] == "misp_event_attribute"][0]
        self.assertEqual(attribute["from"], f"misp:{EVENT_UUID}")
        self.assertEqual(attribute["to"], f"misp:attribute:{ATTR_UUID}")
        self.assertEqual(attribute["provenance"]["field"], "Event.Attribute[0].uuid")
        self.assertEqual(attribute["provenance"]["format"], "misp")

    def test_opencti_entity_links_use_declared_ids(self):
        data = bundle(
            objects=[
                opencti(ENTITY_UUID, **{"from": {"id": OTHER_UUID}}),
                opencti(OTHER_UUID),
            ]
        )
        result = correlate_cti_records(data)
        links = [link for link in result["links"] if link["kind"] == "opencti_link"]
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["from"], f"opencti:{ENTITY_UUID}")
        self.assertEqual(links[0]["to"], f"opencti:{OTHER_UUID}")
        self.assertEqual(links[0]["provenance"]["format"], "opencti")

    def test_people_are_never_linked_or_emitted(self):
        data = bundle(
            objects=[
                stix("indicator", IND_A, pattern="x"),
                person(),
                stix(
                    "relationship",
                    REL_C,
                    relationship_type="related-to",
                    source_ref=INDICATOR,
                    target_ref=IDENTITY,
                ),
            ]
        )
        result = correlate_cti_records(data)
        self.assertEqual(result["totals"]["links_by_kind"].get("stix_relationship", 0), 0)
        self.assertGreaterEqual(result["totals"]["person_links_skipped"], 1)
        for link in result["links"]:
            self.assertNotIn(IDENTITY, link["from"])
            self.assertNotIn(IDENTITY, link["to"])
        assert_no_people_data(self, result)

    def test_person_source_records_do_not_emit_links(self):
        data = bundle(objects=[person(), opencti(ENTITY_UUID, **{"from": {"id": IDENTITY}})])
        result = correlate_cti_records(data)
        self.assertEqual(result["links"], [])
        self.assertGreaterEqual(result["totals"]["person_records"], 1)

    def test_deterministic_order_and_no_mutation(self):
        data = self.stix_bundle()
        data["objects"].reverse()
        data_copy = copy.deepcopy(data)
        first = correlate_cti_records(data).as_dict()
        second = correlate_cti_records(data).as_dict()
        self.assertEqual(first, second)
        self.assertEqual(data, data_copy)

    def test_max_links_cap_keeps_full_totals(self):
        data = bundle(
            objects=[
                stix("indicator", IND_A, pattern="x"),
                stix("malware", MAL_B, name="y"),
                stix("sighting", SIGHT_D, object_refs=[INDICATOR, MALWARE]),
                stix("sighting", REL_C, object_refs=[INDICATOR, MALWARE]),
            ]
        )
        result = correlate_cti_records(data, max_links=1)
        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(result["totals"]["links_total"], 4)
        self.assertIn("CORRELATION_TRUNCATED", all_reasons(result))

    def test_invalid_options_and_sources_fail_closed(self):
        with self.assertRaises(TypeError):
            correlate_cti_records(None)
        with self.assertRaises(TypeError):
            correlate_cti_records(bundle(), max_links=True)
        with self.assertRaises(ValueError):
            correlate_cti_records(bundle(), max_links=0)

    def test_notes_state_no_causality_and_no_people(self):
        result = correlate_cti_records(self.stix_bundle())
        joined = " ".join(result.notes)
        self.assertIn("no", joined.lower())
        self.assertTrue(any("person" in note for note in result.notes))

    def test_malformed_reference_is_rejected_and_never_copied(self):
        # A value in a ref field is not a declared identifier: it must become
        # REF_INVALID, never a dangling edge carrying the raw value.
        data = bundle(
            objects=[
                stix(
                    "relationship",
                    REL_C,
                    relationship_type="related-to",
                    source_ref="ana@example.com",
                    target_ref=MALWARE,
                )
            ]
        )
        result = correlate_cti_records(data)
        self.assertFalse(result.valid)
        self.assertIn("REF_INVALID", all_reasons(result))
        self.assertEqual(result["links"], [])
        self.assertNotIn("ana@example.com", json.dumps(result.as_dict(), ensure_ascii=False))


class ReaderIntegrationTests(unittest.TestCase):
    """Reader outputs must be accepted directly, with their provenance kept."""

    def setUp(self):
        try:
            from garbage_intel import cti_bundle_reader
        except ImportError:  # pragma: no cover - before T002 lands
            self.skipTest("cti_bundle_reader is not available")
        self.reader = cti_bundle_reader

    def raw_bundle(self):
        return {
            "type": "bundle",
            "objects": [
                stix("indicator", IND_A, pattern="[domain-name:value = 'x.example']"),
                stix("malware", MAL_B, name="Synthetic"),
                stix(
                    "relationship",
                    REL_C,
                    relationship_type="indicates",
                    source_ref=INDICATOR,
                    target_ref=MALWARE,
                ),
            ],
        }

    def test_reader_result_is_accepted_by_all_three_verbs(self):
        read = self.reader.read_stix_bundle(self.raw_bundle())
        self.assertEqual(compare_cti_bundles(read, read)["summary"]["verdict"], "unchanged")
        self.assertEqual(detect_cti_changes(read, read)["verdicts"]["overall"], "unchanged")
        result = correlate_cti_records(read)
        self.assertTrue(result.valid)
        self.assertEqual(result["totals"]["links_by_kind"]["stix_relationship"], 1)

    def test_reader_per_field_paths_survive_into_link_provenance(self):
        read = self.reader.read_stix_bundle(self.raw_bundle())
        result = correlate_cti_records(read)
        link = [item for item in result["links"] if item["kind"] == "stix_relationship"][0]
        fields = link["provenance"].get("reader_fields", {})
        self.assertTrue(fields)
        self.assertTrue(any("$.objects[" in path for path in fields.values()))

    def test_flattened_misp_reader_output_links_event_to_attribute(self):
        read = self.reader.read_misp_export(
            {
                "Event": {
                    "uuid": EVENT_UUID,
                    "info": "synthetic exercise",
                    "Attribute": [misp_attribute(ATTR_UUID)],
                }
            }
        )
        result = correlate_cti_records(read)
        self.assertTrue(result.valid)
        link = [item for item in result["links"] if item["kind"] == "misp_event_attribute"][0]
        self.assertEqual(link["from"], f"misp:{EVENT_UUID}")
        self.assertEqual(link["to"], f"misp:{ATTR_UUID}")
        self.assertEqual(link["field"], "event_uuid")

    def test_opencti_reader_entity_in_two_scopes_is_one_identity(self):
        read = self.reader.read_opencti_export(
            {
                "data": {
                    "entities": [
                        {
                            "entity_type": "Domain-Name",
                            "standard_id": f"domain-name--{ENTITY_UUID}",
                            "value": "evil.example",
                        }
                    ]
                }
            }
        )
        self.assertTrue(compare_cti_bundles(read, read).valid)
        self.assertTrue(correlate_cti_records(read).valid)


if __name__ == "__main__":
    unittest.main()
