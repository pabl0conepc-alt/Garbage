"""Tests for CTI inventory, classification and index (ETAPA 004 / T003).

All fixtures are in-memory, operator-supplied CTI records. No network, socket,
database, SQL or schema change is involved. A subprocess is used only for the
deterministic hash-seed probe. The suite exercises the real
``cti_bundle_model`` and ``cti_bundle_reader`` contracts when present and the
local fallbacks otherwise.

Run: ``python3 -m unittest tests.test_cti_bundle_inventory -v``.
"""

from __future__ import annotations

import copy
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from garbage_intel import cti_bundle_inventory as ci

# macOS: the temp dir is /var/..., a symlink to /private/var/...; the
# modules return resolved paths, so create temp dirs under the resolved base.
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())

try:  # optional adapter, used by the reader-provenance tests
    from garbage_intel import cti_bundle_reader as reader
except ImportError:  # pragma: no cover - isolation
    reader = None


def codes(messages: list[str]) -> set[str]:
    """Reason codes of contract-shaped ``CODE: detail`` strings."""
    return {str(text).split(":", 1)[0] for text in messages}


def bundle(*objects: dict, source: str | None = None) -> dict:
    data: dict = {"objects": list(objects)}
    if source is not None:
        data["source"] = source
    return data


def indicator(object_id: str = "indicator--1", **extra: object) -> dict:
    return {
        "type": "indicator", "id": object_id, "name": "sample",
        "pattern": "[domain-name:value = 'example.test']",
        "pattern_type": "stix", "labels": ["beta", "alpha"], **extra,
    }


def domain(object_id: str = "domain-name--1", value: str = "example.test") -> dict:
    return {"type": "domain-name", "id": object_id, "value": value}


class InventoryTests(unittest.TestCase):
    # -- stable, deduplicated catalogue -------------------------------------

    def test_order_does_not_change_catalogue_or_json(self):
        objects = [
            indicator(),
            domain(),
            {
                "type": "relationship", "id": "relationship--1",
                "relationship_type": "based-on",
                "source_ref": "indicator--1", "target_ref": "domain-name--1",
            },
            {"type": "attack-pattern", "id": "attack-pattern--1", "name": "T1059"},
        ]
        forward = ci.inventory_cti(bundle(*objects, source="stix"))
        backward = ci.inventory_cti(bundle(*reversed(objects), source="stix"))
        self.assertEqual(forward.as_dict(), backward.as_dict())
        self.assertEqual(
            json.dumps(forward.as_dict(), sort_keys=True),
            json.dumps(backward.as_dict(), sort_keys=True),
        )
        ids = [row["object_id"] for row in forward["catalog"]]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), len(set(ids)))

    def test_stable_ids_ignore_python_hash_seed(self):
        repo = str(Path(__file__).resolve().parents[1])
        probe = (
            "import sys;sys.path.insert(0, %r);"
            "from garbage_intel import cti_bundle_inventory as ci;"
            "print(ci._canonical_text({'labels': {'alpha', 'beta', 'gamma'}}),"
            "ci._digest(ci._canonical_text({'labels': {'alpha', 'beta', 'gamma'}})))"
        ) % repo
        outputs = []
        for seed in ("0", "1", "9"):
            with self.subTest(seed=seed):
                env = dict(os.environ, PYTHONHASHSEED=seed)
                outputs.append(
                    subprocess.check_output(
                        [sys.executable, "-c", probe], cwd=repo, env=env, text=True
                    ).strip()
                )
        self.assertEqual(len(set(outputs)), 1, outputs)

    def test_duplicate_declared_id_is_deduplicated_and_reported(self):
        report = ci.inventory_cti(bundle(
            {"type": "indicator", "id": "indicator--dup", "name": "first"},
            {"type": "indicator", "id": "indicator--dup", "name": "second"},
        ))
        self.assertEqual(report["totals"]["objects_out"], 1)
        self.assertEqual(report["catalog"][0]["occurrences"], 2)
        self.assertIn("DUPLICATE_OBJECT_ID", codes(report["issues"]))
        self.assertIn("ID_CONFLICT", codes(report["issues"]))
        self.assertEqual(report["totals"]["id_conflicts"], 1)

    def test_identical_content_without_id_is_deduplicated(self):
        record = {"type": "domain-name", "value": "shared.test"}
        report = ci.inventory_cti(bundle(record, copy.deepcopy(record)))
        self.assertEqual(report["totals"]["objects_out"], 1)
        self.assertEqual(report["catalog"][0]["occurrences"], 2)
        self.assertIn("DUPLICATE_CONTENT", codes(report["issues"]))
        self.assertIsNone(report["catalog"][0]["declared_id"])

    def test_same_content_under_two_ids_is_reported(self):
        record = {"type": "domain-name", "value": "same.test"}
        first = dict(record, id="domain-name--a")
        second = dict(record, id="domain-name--b")
        report = ci.inventory_cti(bundle(first, second))
        self.assertEqual(report["totals"]["objects_out"], 2)
        self.assertIn("CONTENT_DUPLICATE_IDS", codes(report["issues"]))

    def test_all_emitted_lists_are_sorted(self):
        report = ci.inventory_cti(bundle(
            indicator("indicator--z"), domain("domain-name--a"),
            {"type": "attack-pattern", "id": "attack-pattern--m"},
        ))
        for key in ("provenance", "stable_ids", "digests"):
            for row in report["catalog"]:
                self.assertEqual(row[key], sorted(row[key]))
        for value in report["by_type"].values():
            self.assertEqual(value, sorted(value))

    # -- per-field provenance ------------------------------------------------

    def test_reader_provenance_is_kept_per_field(self):
        if reader is None:  # pragma: no cover - isolation
            self.skipTest("cti_bundle_reader not available")
        raw = {"Event": {"uuid": "event-1", "info": "test", "Attribute": [
            {"type": "ip-dst", "value": "198.51.100.4", "event_id": "1"},
        ]}}
        read = reader.read_misp_export(raw)
        report = ci.inventory_cti(read)
        attribute = next(
            row for row in report["catalog"] if row["declared_type"] == "misp-attribute"
        )
        labels = attribute["field_provenance"]["value"]
        self.assertTrue(any("value" in label for label in labels), labels)
        self.assertTrue(any(label.startswith("declared:") for label in labels), labels)
        self.assertIn("PROVENANCE_BY_FIELD", codes(report["notes"]))

    def test_reader_issues_and_notes_are_carried(self):
        if reader is None:  # pragma: no cover - isolation
            self.skipTest("cti_bundle_reader not available")
        read = reader.read_stix_bundle({
            "type": "bundle", "id": "bundle--1",
            "objects": [{"type": "indicator", "id": "indicator--1"}],
        })
        report = ci.inventory_cti(read)
        self.assertIn("spec_version", json.dumps(report.as_dict()).lower())

    def test_positional_provenance_is_normalised(self):
        report = ci.inventory_cti(bundle({
            "type": "indicator", "id": "indicator--1",
            "provenance": {"type": "$.objects[3].type", "id": "$.objects[3].id"},
        }))
        entry = report["catalog"][0]
        self.assertIn("declared:$.objects[*].type", entry["field_provenance"]["type"])
        second = ci.inventory_cti(bundle({
            "type": "indicator", "id": "indicator--1",
            "provenance": {"type": "$.objects[9].type", "id": "$.objects[9].id"},
        })).as_dict()
        self.assertEqual(entry["field_provenance"], second["catalog"][0]["field_provenance"])
        self.assertEqual(entry["fields"], second["catalog"][0]["fields"])

    def test_provenance_is_never_inferred_from_values(self):
        report = ci.inventory_cti(bundle(
            {"type": "domain-name", "value": "alpha-beta.source"}
        ))
        entry = report["catalog"][0]
        self.assertEqual(entry["provenance"], ["undeclared"])
        self.assertEqual(entry["field_provenance"]["value"], ["undeclared"])

    def test_collections_get_collection_provenance(self):
        payload = {
            "source": "operator-export",
            "objects": [indicator()],
            "collections": {"taxii-a": [domain()], "taxii-b": [
                {"type": "attack-pattern", "id": "attack-pattern--1"},
            ]},
        }
        report = ci.inventory_cti(payload)
        self.assertEqual(report["totals"]["objects_out"], 3)
        self.assertEqual(report["totals"]["collections"], 2)
        tags = {
            row["object_id"]: row["provenance"] for row in report["catalog"]
        }
        self.assertIn("collection:taxii-a", tags["domain-name--1"])
        self.assertIn("collection:taxii-b", tags["attack-pattern--1"])
        self.assertIn("bundle:operator-export", tags["indicator--1"])

    # -- privacy, safety and result surface ---------------------------------

    def test_person_fields_and_objects_are_never_emitted(self):
        payload = bundle({
            "type": "identity", "id": "identity--1", "identity_class": "individual",
            "name": "Alice Example", "contact_information": "alice@example.test",
        }, {
            "type": "indicator", "id": "indicator--1",
            "username": "alice", "user_id": 98765, "email": "alice@example.test",
            "full_name": "Alice Example", "pattern": "[domain-name:value = 'x.test']",
        }, {
            "type": "user-account", "id": "user-account--1", "account_login": "alice",
        })
        dump = json.dumps(ci.inventory_cti(payload).as_dict(), ensure_ascii=False)
        for needle in (
            "alice", "98765", "example.test", "Alice Example", "username",
            "user_id", "email", "full_name", "account_login", "user-account--1",
        ):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, dump)
        self.assertIn("PERSON_OBJECT_SKIPPED", codes(
            ci.inventory_cti(payload).notes
        ))
        self.assertIn("NO_PEOPLE_FIELDS", codes(ci.inventory_cti(payload).notes))

    def test_input_is_not_mutated(self):
        payload = bundle(indicator(), domain())
        snapshot = copy.deepcopy(payload)
        ci.inventory_cti(payload)
        self.assertEqual(payload, snapshot)

    def test_empty_bundle_is_valid(self):
        report = ci.inventory_cti({})
        self.assertTrue(report["valid"])
        self.assertEqual(report["totals"]["objects_out"], 0)
        self.assertEqual(report["catalog"], [])
        self.assertIn("EMPTY_SOURCE", codes(report["notes"]))

    def test_invalid_argument_types_raise(self):
        for value in (12345, object(), 3.5):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises((TypeError, ci.ValidationError)):
                    ci.inventory_cti(value)
        with self.assertRaises((TypeError, ci.ValidationError)):
            ci.inventory_cti({"objects": ["not-a-mapping"]})

    def test_json_text_bytes_and_bundle_are_equivalent(self):
        payload = bundle(indicator(), domain("domain-name--2", "two.test"), source="stix")
        variants = (
            payload,
            json.dumps(payload),
            json.dumps(payload).encode("utf-8"),
            memoryview(json.dumps(payload).encode("utf-8")),
        )
        reports = [ci.inventory_cti(item).as_dict() for item in variants]
        for report in reports[1:]:
            self.assertEqual(report, reports[0])

    def test_oversized_source_raises_cti_limit_error(self):
        with self.assertRaises(ci.CtiLimitError):
            ci.inventory_cti("a" * (ci.MAX_BYTES + 1))

    def test_result_surface_has_contract_vocabulary(self):
        report = ci.inventory_cti(bundle(indicator()))
        for key in ("valid", "issues", "notes", "totals", "catalog", "by_id", "value"):
            self.assertIn(key, report)
        self.assertIsInstance(report["valid"], bool)
        self.assertEqual(report.valid, report["valid"])
        self.assertIsInstance(report.as_dict(), dict)
        self.assertTrue(all(isinstance(text, str) for text in report["issues"]))
        converted = report.to_result()
        self.assertTrue(hasattr(converted, "valid"))
        self.assertIs(converted.valid, True)


class ClassificationTests(unittest.TestCase):
    def test_stix_types_deterministic_with_reason_codes(self):
        report = ci.classify_cti(bundle(
            indicator(), domain(),
            {
                "type": "relationship", "id": "relationship--1",
                "relationship_type": "based-on",
                "source_ref": "indicator--1", "target_ref": "domain-name--1",
            },
        ))
        by_id = {row["object_id"]: row for row in report["classification"]}
        self.assertEqual(by_id["indicator--1"]["family"], "stix")
        self.assertEqual(by_id["indicator--1"]["object_type"], "indicator")
        self.assertIn("STIX_SDO_TYPE", by_id["indicator--1"]["reason_codes"])
        self.assertIn("STIX_PATTERN_FIELD", by_id["indicator--1"]["reason_codes"])
        self.assertEqual(by_id["domain-name--1"]["object_type"], "domain-name")
        self.assertIn("STIX_SCO_TYPE", by_id["domain-name--1"]["reason_codes"])
        self.assertIn("STIX_SRO_TYPE", by_id["relationship--1"]["reason_codes"])
        self.assertIn("STIX_REFERENCE_FIELDS", by_id["relationship--1"]["reason_codes"])
        self.assertTrue(all(row["reason_codes"] for row in report["classification"]))

    def test_misp_types_and_attribute_type_code(self):
        if reader is None:  # pragma: no cover - isolation
            self.skipTest("cti_bundle_reader not available")
        read = reader.read_misp_export({"Event": {"uuid": "e-1", "info": "i", "Attribute": [
            {"type": "ip-dst", "value": "203.0.113.9", "event_id": "1"},
        ]}})
        report = ci.classify_cti(read)
        families = {row["object_type"] for row in report["classification"]}
        self.assertIn("misp-event", families)
        self.assertIn("misp-attribute", families)
        attribute = next(row for row in report["classification"]
                         if row["object_type"] == "misp-attribute")
        self.assertIn("MISP_ATTRIBUTE_TYPE", attribute["reason_codes"])

    def test_opencti_extension_is_classified_as_opencti(self):
        payload = bundle({
            "entity_type": "Threat-Actor", "x_opencti_id": "octi-1",
            "name": "tracked cluster", "x_opencti_score": 65,
        })
        rows = ci.classify_cti(payload)["classification"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["family"], "opencti")
        self.assertIn("OPENCTI_EXTENSION_DECLARED", rows[0]["reason_codes"])
        self.assertIn("OPENCTI_ENTITY_TYPE", rows[0]["reason_codes"])

    def test_unknown_object_uses_stable_unrecognised_code(self):
        rows = ci.classify_cti(bundle({"foo": "bar"}))["classification"]
        self.assertEqual(rows[0]["family"], "unknown")
        self.assertEqual(rows[0]["object_type"], "unknown")
        self.assertIn("UNRECOGNISED_TYPE", rows[0]["reason_codes"])
        self.assertIn("CLASSIFICATION_NOT_ATTRIBUTION", rows[0]["reason_codes"])

    def test_order_independent_classification(self):
        objects = [indicator(), domain(), {"type": "attack-pattern", "id": "attack-pattern--1"}]
        first = ci.classify_cti(bundle(*objects)).as_dict()
        second = ci.classify_cti(bundle(*reversed(objects))).as_dict()
        self.assertEqual(first, second)

    def test_classification_carries_no_people_and_claims_no_attribution(self):
        payload = bundle(indicator(username="alice", email="alice@private.test"))
        dump = json.dumps(ci.classify_cti(payload).as_dict(), ensure_ascii=False)
        for needle in ("alice", "private.test", "username", "email"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, dump)
        report = ci.classify_cti(payload)
        self.assertTrue(all(
            "CLASSIFICATION_NOT_ATTRIBUTION" in row["reason_codes"]
            for row in report["classification"]
        ))

    def test_family_type_and_reason_counts(self):
        report = ci.classify_cti(bundle(indicator(), domain()))
        self.assertEqual(report["totals"]["by_family"]["stix"], 2)
        self.assertEqual(len(report["by_id"]), 2)
        self.assertEqual(report["reason_codes"]["STIX_TYPE_DECLARED"], 2)
        self.assertEqual(report["classification"], report["value"])

    def test_classify_accepts_inventory_report(self):
        inventory = ci.inventory_cti(bundle(indicator(), domain()))
        direct = ci.classify_cti(bundle(indicator(), domain())).as_dict()
        self.assertEqual(ci.classify_cti(inventory).as_dict(), direct)

    def test_all_emitted_reason_codes_are_declared(self):
        report = ci.classify_cti(bundle(
            indicator(), domain(),
            {"type": "x-acme-custom", "id": "x-acme-custom--1"},
            {"type": "marking-definition", "id": "marking-definition--1"},
        ))
        for row in report["classification"]:
            for code in row["reason_codes"]:
                self.assertIn(code, ci.REASON_CODES)


class IndexTests(unittest.TestCase):
    def make_index(self) -> ci.IndexResult:
        return ci.index_cti(bundle(
            indicator(), domain(),
            {"type": "relationship", "id": "relationship--1",
             "relationship_type": "based-on", "source_ref": "indicator--1",
             "target_ref": "domain-name--1"},
            source="stix",
        ))

    def test_index_document_is_serializable_and_bounded(self):
        result = self.make_index()
        document = result.value
        self.assertEqual(document["schema"], ci.INDEX_SCHEMA)
        self.assertIsInstance(document["objects"], list)
        self.assertTrue(all(isinstance(row, dict) for row in document["objects"]))
        text = json.dumps(document, sort_keys=True, separators=(",", ":"))
        self.assertEqual(json.loads(text)["digest"], document["digest"])
        self.assertLessEqual(len(ci.canonical_index_bytes(result)), ci.MAX_INDEX_BYTES)
        self.assertEqual(result.totals["objects"], 3)

    def test_index_bytes_are_stable_across_input_order(self):
        objects = [indicator(), domain(), {"type": "attack-pattern", "id": "attack-pattern--1"}]
        first = ci.index_cti(bundle(*objects, source="stix"))
        second = ci.index_cti(bundle(*reversed(objects), source="stix"))
        self.assertEqual(ci.canonical_index_bytes(first), ci.canonical_index_bytes(second))
        self.assertEqual(first.value["digest"], second.value["digest"])

    def test_query_by_id_type_family_and_field(self):
        index = self.make_index()
        by_id = ci.query_cti_index(index, object_id="indicator--1")
        self.assertEqual(by_id.totals["matches"], 1)
        self.assertEqual(by_id.value[0]["object_id"], "indicator--1")
        self.assertEqual(ci.query_cti_index(index, type="domain-name").totals["matches"], 1)
        self.assertEqual(ci.query_cti_index(index, family="stix").totals["matches"], 3)
        self.assertEqual(ci.query_cti_index(index, field="pattern").totals["matches"], 1)
        self.assertEqual(ci.query_cti_index(index, source="bundle:stix").totals["matches"], 3)

    def test_query_by_value_and_reason_code(self):
        index = self.make_index()
        by_value = ci.query_cti_index(index, field="value", value="example.test")
        self.assertEqual(by_value.totals["matches"], 1)
        self.assertEqual(by_value.value[0]["object_id"], "domain-name--1")
        by_code = ci.query_cti_index(index, reason_code="STIX_SCO_TYPE")
        self.assertEqual(by_code.totals["matches"], 1)

    def test_query_accepts_multiple_values_as_or(self):
        index = self.make_index()
        result = ci.query_cti_index(
            index, object_id=["indicator--1", "domain-name--1"]
        )
        self.assertEqual(result.totals["matches"], 2)

    def test_query_limit_and_no_match_notes(self):
        index = self.make_index()
        limited = ci.query_cti_index(index, family="stix", limit=2)
        self.assertEqual(limited.totals["matches"], 3)
        self.assertEqual(len(limited.value), 2)
        self.assertIn("QUERY_TRUNCATED", codes(limited.notes))
        empty = ci.query_cti_index(index, object_id="missing--1")
        self.assertEqual(empty.value, [])
        self.assertIn("QUERY_NO_MATCH", codes(empty.notes))

    def test_query_rejects_unknown_fields_and_bad_values(self):
        index = self.make_index()
        with self.assertRaises(ci.ValidationError):
            ci.query_cti_index(index, surprise="x")
        with self.assertRaises(ci.ValidationError):
            ci.query_cti_index(index, limit=0)
        with self.assertRaises(ci.ValidationError):
            ci.query_cti_index(index, family=object())

    def test_reindex_from_document_is_identical(self):
        index = self.make_index()
        self.assertEqual(
            ci.canonical_index_bytes(ci.index_cti(index)),
            ci.canonical_index_bytes(index),
        )
        self.assertEqual(
            ci.canonical_index_bytes(ci.index_cti(index.value)),
            ci.canonical_index_bytes(index),
        )

    def test_query_accepts_serialized_document(self):
        index = self.make_index()
        text = json.dumps(index.value)
        self.assertEqual(
            ci.query_cti_index(text, family="stix").value,
            ci.query_cti_index(index, family="stix").value,
        )

    def test_write_read_index_and_path_escape(self):
        index = self.make_index()
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "index.json")
            written = ci.write_cti_index(index, target, directory)
            self.assertTrue(Path(target).is_file())
            self.assertEqual(written.value, target)
            loaded = ci.read_cti_index(target, directory)
            self.assertEqual(loaded.value["digest"], index.value["digest"])
            with self.assertRaises(ci.ValidationError):
                ci.write_cti_index(index, os.path.join(directory, "..", "escape.json"), directory)

    def test_index_size_limit_raises(self):
        original = ci.MAX_INDEX_BYTES
        try:
            ci.MAX_INDEX_BYTES = 10
            with self.assertRaises(ci.CtiLimitError):
                self.make_index()
        finally:
            ci.MAX_INDEX_BYTES = original

    def test_index_result_has_contract_shape(self):
        result = self.make_index()
        payload = result.as_dict()
        for key in ("value", "valid", "issues", "notes", "totals"):
            self.assertIn(key, payload)
        self.assertTrue(result.valid)
        self.assertEqual(len(result), 3)
        self.assertEqual(len(list(result)), 3)

    def test_no_sql_no_db_import_and_no_schema_change(self):
        source = inspect.getsource(ci)
        for needle in ("import sqlite", "from .db", "import db", "SELECT ", "INSERT ", "CREATE TABLE"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, source)
        self.assertNotIn("db", ci.__dict__)


class ContractBindingTests(unittest.TestCase):
    def test_contract_primitives_are_re_exported(self):
        try:
            from garbage_intel import cti_bundle_model as model
        except ImportError:  # pragma: no cover - isolation
            self.skipTest("cti_bundle_model not available")
        self.assertIs(ci.ValidationError, model.ValidationError)
        self.assertIs(ci.CtiLimitError, model.CtiLimitError)
        self.assertIs(ci.canonical, model.canonical)
        self.assertIs(ci.stable_id, model.stable_id)

    def test_module_declares_documented_api(self):
        for name in ("inventory_cti", "classify_cti", "index_cti", "query_cti_index",
                     "canonical_index_bytes", "write_cti_index", "read_cti_index"):
            self.assertIn(name, ci.__all__)
            self.assertTrue(callable(getattr(ci, name)))

    def test_source_modules_declare_no_person_fields(self):
        # Content is checked in the privacy tests; here we pin the allowlist.
        for needle in ("username", "user_id", "full_name", "account_login"):
            with self.subTest(needle=needle):
                self.assertTrue(ci._is_person_key(needle))
        self.assertFalse(ci._is_person_key("created_by_ref"))
        self.assertFalse(ci._is_person_key("x_opencti_score"))


class AdversarialAuditTests(unittest.TestCase):
    """Regressions for the D02 audit of inventory/classify/index."""

    def test_person_key_aliases_are_filtered(self):
        for key in (
            "e-mail", "e_mail", "user_name", "user-name", "firstName",
            "lastName", "birth_date", "contact_info", "surname",
        ):
            with self.subTest(alias=key):
                self.assertTrue(ci._is_person_key(key))
        # The real CTI allowlist must remain readable (no false positives).
        for key in sorted(ci._FIELD_ALLOWLIST):
            with self.subTest(allowlisted=key):
                self.assertFalse(ci._is_person_key(key), key)

    def test_aliased_person_values_are_never_emitted(self):
        record = {
            "type": "indicator", "id": "indicator--1",
            "e-mail": "alias@private.test", "user_name": "alias-user",
            "firstName": "Alias", "birth_date": "1980-01-01",
            "pattern": "[domain-name:value = 'safe.test']",
        }
        dump = json.dumps(ci.inventory_cti(bundle(record)).as_dict(), ensure_ascii=False)
        for needle in (
            "alias@private.test", "alias-user", "Alias", "1980-01-01",
            "e_mail", "user_name", "firstName", "birth_date",
        ):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, dump)

    def test_nested_person_fields_are_never_emitted(self):
        payload = bundle(
            {
                "type": "indicator", "id": "indicator--1",
                "extensions": {
                    "username": "nested-user", "e-mail": "nested@private.test",
                    "note": "keep-me",
                },
                "external_references": [
                    {"source_name": "x", "identity": {"full_name": "Nested Person"}},
                ],
            },
            {
                "type": "indicator", "id": "indicator--2",
                "description": "declared description",
                "provenance": {
                    "description": {"email": "prov@private.test", "system": "sys"},
                },
            },
        )
        for report in (
            ci.inventory_cti(payload), ci.classify_cti(payload), ci.index_cti(payload),
        ):
            dump = json.dumps(report.as_dict(), ensure_ascii=False)
            for needle in (
                "nested-user", "nested@private.test", "Nested Person",
                "prov@private.test", "username", "full_name",
            ):
                with self.subTest(needle=needle, verb=type(report).__name__):
                    self.assertNotIn(needle, dump)
        kept = json.dumps(ci.inventory_cti(payload).as_dict(), ensure_ascii=False)
        self.assertIn("keep-me", kept)
        self.assertIn("declared.system:sys", kept)

    def test_field_and_value_filters_are_coupled(self):
        index = ci.index_cti(bundle(
            {
                "type": "indicator", "id": "indicator--1", "name": "SHARED",
                "pattern": "[domain-name:value = 'other.test']",
            },
            {"type": "domain-name", "id": "domain-name--1", "value": "SHARED"},
        ))
        self.assertEqual(
            ci.query_cti_index(index, field="pattern", value="SHARED").value, []
        )
        self.assertEqual(
            [row["object_id"] for row in ci.query_cti_index(
                index, field="name", value="SHARED").value],
            ["indicator--1"],
        )
        self.assertEqual(
            len(ci.query_cti_index(index, value="SHARED").value), 2
        )

    def test_symlink_and_directory_targets_are_rejected(self):
        index = ci.index_cti(bundle(indicator(), domain()))
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "index.json")
            ci.write_cti_index(index, target, directory)
            link = os.path.join(directory, "link.json")
            os.symlink(target, link)
            for verb, action in (
                ("read", lambda: ci.read_cti_index(link, directory)),
                ("write", lambda: ci.write_cti_index(index, link, directory)),
            ):
                with self.subTest(verb=verb):
                    with self.assertRaises(ci.ValidationError) as caught:
                        action()
                    self.assertIn("INVALID_FILE_TYPE", str(caught.exception))
            with self.assertRaises(ci.ValidationError):
                ci.read_cti_index(directory, directory)
            with self.assertRaises(ci.ValidationError):
                ci.write_cti_index(index, directory, directory)
            self.assertTrue(Path(target).is_file())

    def test_declared_id_colliding_with_content_digest_is_disambiguated(self):
        plain = {"type": "domain-name", "value": "z.test"}
        digest = ci.inventory_cti(bundle(plain))["catalog"][0]["content_digest"]
        payload = bundle(plain, dict(plain, id=digest))
        report = ci.inventory_cti(payload)
        ids = [row["object_id"] for row in report["catalog"]]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(len(report["by_id"]), 2)
        self.assertIn("OBJECT_ID_COLLISION", codes(report["issues"]))
        index = ci.index_cti(payload)
        self.assertEqual(len(index.value["by_id"]), 2)
        self.assertEqual(
            ci.query_cti_index(index, object_id=digest).totals["matches"], 1
        )

    def test_oversized_derived_catalog_raises(self):
        oversized = {
            "schema": ci.INVENTORY_SCHEMA,
            "catalog": [{"object_id": str(i)} for i in range(ci.MAX_OBJECTS + 1)],
        }
        with self.assertRaises(ci.CtiLimitError):
            ci.inventory_cti(oversized)

    def test_sanitized_empty_declared_id_uses_content_digest(self):
        report = ci.inventory_cti(bundle({
            "type": "domain-name", "value": "nullid.test", "id": "\x00\x00",
        }))
        entry = report["catalog"][0]
        self.assertNotEqual(entry["object_id"], "")
        self.assertIsNone(entry["declared_id"])
        self.assertEqual(entry["object_id"], entry["digest"])

    def test_every_emitted_issue_code_is_declared(self):
        import re
        source = inspect.getsource(ci)
        emitted = set(re.findall(r'issue\(\s*"([A-Z0-9_]+)"', source))
        self.assertTrue(emitted)
        self.assertEqual(emitted - set(ci.REASON_CODES), set())

    def test_nested_sets_are_canonical_across_hash_seeds(self):
        repo = str(Path(__file__).resolve().parents[1])
        probe = (
            "import sys;sys.path.insert(0, %r);"
            "from garbage_intel import cti_bundle_inventory as ci;"
            "print(ci._canonical_text({'outer': {'a', 'b', 'c'},"
            "'inner': [frozenset({'z', 'y', 'x'})]}))"
        ) % repo
        outputs = []
        for seed in ("0", "1", "9"):
            with self.subTest(seed=seed):
                env = dict(os.environ, PYTHONHASHSEED=seed)
                outputs.append(
                    subprocess.check_output(
                        [sys.executable, "-c", probe], cwd=repo, env=env, text=True
                    ).strip()
                )
        self.assertEqual(len(set(outputs)), 1, outputs)


if __name__ == "__main__":
    unittest.main()
