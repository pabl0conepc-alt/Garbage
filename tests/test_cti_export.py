"""Phase 8: STIX 2.1, MISP and CSV exports.

Deterministic SCO identifiers were checked against the OASIS stix2 library
(3.0.1); a full export of a sample case passed stix2-validator and loaded in
PyMISP when this was written.
"""

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import cti_export
from garbage_intel.cti_export import (
    TLP, TlpLevel, _sco_id, build_ioc_csv, build_misp, build_stix,
    classification_to_tlp, filter_restricted, is_restricted, marking_definition,
    normalize_tlp, validate_distribution,
)
from garbage_intel.entities import create_entity, create_relationship, link_entity_to_investigation
from garbage_intel.errors import ValidationError
from garbage_intel.modules import attack
from garbage_intel.modules.file_intel import analyze_file
from garbage_intel.store import add_observation, create_investigation, initialize

from tests.test_attack import BUNDLE, reply


class CtiExportCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.directory.name) / "cti.sqlite3")
        initialize(self.database)
        self.case = create_investigation(self.database, "Campanha de phishing")["id"]
        ids = {}
        for kind, identifier, status in (
            ("domain", "Login-Secure.example", "verified"),
            ("ipv4", "192.0.2.10", "not-verified"),
            ("hash", "a" * 64, "not-verified"),
            ("organization", "Hosting Alpha", "not-verified"),
            ("person", "Fulano de Tal", "not-verified"),
        ):
            entity = create_entity(self.database, entity_type=kind, identifier=identifier, name=identifier, verification_status=status)
            link_entity_to_investigation(self.database, self.case, entity["id"])
            ids[kind] = entity["id"]
        create_relationship(self.database, source_entity_id=ids["domain"], target_entity_id=ids["ipv4"], relationship_type="hosted-on", investigation_id=self.case)
        create_relationship(self.database, source_entity_id=ids["ipv4"], target_entity_id=ids["organization"], relationship_type="belongs-to", investigation_id=self.case)
        create_relationship(self.database, source_entity_id=ids["person"], target_entity_id=ids["domain"], relationship_type="associated-with", investigation_id=self.case)
        add_observation(self.database, self.case, title="Página falsa", content="=cmd|' /C calc'!A0 apontou para login-secure.example", source_reference="note://test", collection_basis="user-provided")
        analyze_file(self.database, data=b"MZ" + bytes(2000) + b"https://login-secure.example/x", filename="dropper.bin", investigation_id=self.case)
        index = {"collections": [{"name": "Enterprise ATT&CK", "versions": [{"url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/x.json"}]}]}
        with patch.object(attack, "FETCH", lambda url, **options: reply(url, index if url.endswith("index.json") else BUNDLE)):
            attack.refresh(self.database)
        attack.link(self.database, self.case, "T1566.001")

    def tearDown(self):
        self.directory.cleanup()


class CtiExportTests(CtiExportCase):
    def test_sco_ids_follow_the_specification(self):
        self.assertEqual(_sco_id("domain-name", {"value": "example.org"}), "domain-name--3500c14b-9bde-5393-b4e5-b260aea7e058")
        self.assertEqual(_sco_id("ipv4-addr", {"value": "192.0.2.10"}), "ipv4-addr--a2fbe2c6-009e-52e0-b452-90b71e3109c2")

    def test_stix_bundle(self):
        result = build_stix(self.database, self.case, tlp="green")
        objects = result["bundle"]["objects"]
        by_type = {}
        for item in objects:
            by_type.setdefault(item["type"], []).append(item)
        self.assertEqual(result["skipped"], ["person"])
        self.assertEqual(by_type["domain-name"][0]["value"], "login-secure.example")
        self.assertEqual({item["indicator_types"][0] for item in by_type["indicator"]}, {"unknown"})
        self.assertIn("[ipv4-addr:value = '192.0.2.10']", {item["pattern"] for item in by_type["indicator"]})
        self.assertEqual(by_type["identity"][1]["identity_class"], "organization")
        types = {item["relationship_type"] for item in by_type["relationship"]}
        self.assertTrue({"based-on", "hosted-on", "belongs-to"} <= types)
        self.assertNotIn("associated-with", types)  # the person is not exported
        self.assertEqual(by_type["attack-pattern"][0]["external_references"][0]["external_id"], "T1566.001")
        file_object = next(item for item in by_type["file"] if item.get("name") == "dropper.bin")
        self.assertEqual(len(file_object["hashes"]["SHA-256"]), 64)
        report = by_type["report"][0]
        self.assertEqual(report["name"], "Campanha de phishing")
        self.assertIn(by_type["note"][0]["id"], report["object_refs"])
        self.assertTrue(all(item.get("object_marking_refs") == ["marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"] for item in objects if item["type"] not in ("marking-definition", "identity") or item.get("identity_class") == "organization"))
        again = build_stix(self.database, self.case, tlp="green")["bundle"]["objects"]
        self.assertEqual([item["id"] for item in again], [item["id"] for item in objects])
        with self.assertRaises(ValidationError):
            build_stix(self.database, self.case, tlp="purple")

    def test_misp_event(self):
        event = build_misp(self.database, self.case)["Event"]
        attributes = {(item["type"], item["value"]): item for item in event["Attribute"]}
        self.assertTrue(attributes[("domain", "login-secure.example")]["to_ids"])
        self.assertFalse(attributes[("ip-dst", "192.0.2.10")]["to_ids"])
        self.assertIn(("sha256", "a" * 64), attributes)
        self.assertTrue(any(kind == "filename|sha256" and value.startswith("dropper.bin|") for kind, value in attributes))
        self.assertNotIn("Fulano de Tal", str(event))
        self.assertEqual(event["Tag"][0], {"name": "tlp:amber"})
        self.assertIn('misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"', [tag["name"] for tag in event["Tag"]])

    def test_ioc_csv_escapes_formulas(self):
        rows = list(csv.reader(io.StringIO(build_ioc_csv(self.database, self.case))))
        self.assertEqual(rows[0][:3], ["type", "value", "origin"])
        values = {row[1] for row in rows[1:]}
        self.assertIn("login-secure.example", values)
        self.assertNotIn("Fulano de Tal", values)
        self.assertTrue(all(not cell.startswith("=") for row in rows for cell in row))


class TlpPolicyTests(unittest.TestCase):
    """G-1039/G-1040: TLP levels, STIX markings and distribution rules."""

    def test_tlp_levels_map_to_standard_stix_markings(self):
        self.assertEqual([level.value for level in TlpLevel], ["white", "green", "amber", "red"])
        for level in TlpLevel:
            marking = marking_definition(level)
            self.assertEqual(marking["id"], TLP[level.value][0])
            self.assertEqual(marking["definition_type"], "tlp")
            self.assertEqual(marking["definition"], {"tlp": level.value})
            self.assertEqual(marking["name"], f"TLP:{level.value.upper()}")
        self.assertIs(normalize_tlp("TLP:GREEN"), TlpLevel.GREEN)
        self.assertIs(normalize_tlp({"tlp": "amber"}), TlpLevel.AMBER)
        self.assertIs(normalize_tlp("amber+strict"), TlpLevel.RED)
        with self.assertRaises(ValidationError):
            normalize_tlp("purple")

    def test_internal_classifications_map_to_tlp_and_fail_closed(self):
        self.assertIs(classification_to_tlp("public"), TlpLevel.WHITE)
        self.assertIs(classification_to_tlp("internal"), TlpLevel.GREEN)
        self.assertIs(classification_to_tlp("confidential"), TlpLevel.AMBER)
        self.assertIs(classification_to_tlp("user-provided"), TlpLevel.AMBER)
        self.assertIs(classification_to_tlp("restrito"), TlpLevel.RED)
        self.assertIs(classification_to_tlp("amber+strict"), TlpLevel.RED)
        self.assertIs(classification_to_tlp("rótulo-desconhecido"), TlpLevel.RED)
        self.assertIs(classification_to_tlp({"classification": "restricted"}), TlpLevel.RED)

    def test_distribution_validation(self):
        expected = {
            "white": "public", "green": "community", "amber": "organization", "red": "none",
        }
        for tlp, audience in expected.items():
            if tlp == "red":
                continue  # TLP:RED is only reachable with explicit authorisation
            self.assertEqual(validate_distribution(tlp), (TlpLevel(tlp), audience))
        self.assertEqual(
            validate_distribution("red", distribution="none", allow_restricted=True),
            (TlpLevel.RED, "none"),
        )
        for tlp, audience in (("purple", None), ("amber", "public"), ("green", "public"),
                              ("white", "broadcast"), ("red", None)):
            with self.assertRaises(ValidationError):
                validate_distribution(tlp, distribution=audience)
        with self.assertRaises(ValidationError):
            validate_distribution("red", distribution="community", allow_restricted=True)

    def test_filter_excludes_restricted_unless_authorized(self):
        items = [
            {"entity_type": "domain", "value": "public.example"},
            {"entity_type": "domain", "value": "secret.example", "classification": "restricted"},
            {"entity_type": "domain", "value": "secret2.example", "tlp": "TLP:RED"},
            {"entity_type": "domain", "value": "shared.example", "classification": "restricted", "allow_export": True},
            {"entity_type": "domain", "value": "nested.example", "metadata": {"classification": "restricted", "allow_export": True}},
            {"entity_type": "domain", "value": "payload.example", "export_allowed": True,
             "analysis_json": '{"classification":"restricted","allow_export":true}'},
            {"entity_type": "ipv4", "value": "192.0.2.1", "collection_basis": "user-provided"},
            {"entity_type": "ipv4", "value": "192.0.2.2", "collection_basis": "restricted"},
            {"entity_type": "ipv4", "value": "192.0.2.3", "collection_basis": "TLP_RED"},
            {"entity_type": "ipv4", "value": "192.0.2.4", "collection_basis": "tlp-red"},
            {"entity_type": "file", "value": "x", "metadata": {"classification": "segredo"}},
        ]
        kept = filter_restricted(items)
        self.assertEqual(
            [item["value"] for item in kept],
            ["public.example", "192.0.2.1"],
        )
        self.assertEqual(len(filter_restricted(items, allow_restricted=True)), len(items))
        self.assertTrue(is_restricted({"classification": "unrecognised-label"}))
        self.assertFalse(is_restricted("public"))
        self.assertFalse(is_restricted(None))

    def test_tlp_prefixed_collection_basis_is_restricted(self):
        # collection_basis is free-form, but an explicit TLP:RED label — with
        # or without the prefix — must never be treated as unrestricted.
        for label in ("tlp:red", "TLP:RED", "TLP RED", "TLP_RED", "tlp-red", "tlp:amber+strict"):
            with self.subTest(label=label):
                record = {
                    "entity_type": "domain", "identifier": "secret.example",
                    "collection_basis": label,
                }
                self.assertTrue(is_restricted(record))
                self.assertEqual(filter_restricted([record]), [])


class RestrictedExportTests(CtiExportCase):
    """G-1041: restricted records stay out of every package by default."""

    def _with_restricted_records(self, test):
        real_report, real_extras = cti_export.build_report, cti_export._case_extras

        def report(database, investigation_id, *args, **kwargs):
            result = real_report(database, investigation_id, *args, **kwargs)
            result["entities"] = result["entities"] + [{
                "id": "restricted-entity", "entity_type": "domain", "identifier": "secret.example",
                "name": "secret.example", "verification_status": "not-verified",
                "confidence": "unconfirmed", "created_at": "2026-01-01T00:00:00Z",
                "classification": "restricted",
            }]
            result["observations"] = result["observations"] + [{
                "id": "restricted-observation", "title": "Restrito", "content": "CLASSIFIED-XYZ",
                "recorded_at": "2026-01-01T00:00:00Z", "classification": "restrito",
            }]
            return result

        def extras(database, investigation_id):
            files, techniques = real_extras(database, investigation_id)
            files.append({
                "id": "restricted-file", "file_name": "secret.bin", "sha256": "b" * 64,
                "analysis_json": json.dumps({"classification": "restricted"}),
                "created_at": "2026-01-01T00:00:00Z",
            })
            return files, techniques

        with patch.object(cti_export, "build_report", report), patch.object(cti_export, "_case_extras", extras):
            return test()

    def test_restricted_records_are_excluded_from_all_formats(self):
        def check():
            stix = build_stix(self.database, self.case, tlp="green")
            stix_text = json.dumps(stix["bundle"])
            self.assertNotIn("secret.example", stix_text)
            self.assertNotIn("CLASSIFIED-XYZ", stix_text)
            self.assertNotIn("secret.bin", stix_text)
            self.assertIn("restricted:domain", stix["skipped"])
            self.assertEqual(stix["distribution"], "community")

            misp = build_misp(self.database, self.case, tlp="green")["Event"]
            self.assertNotIn("secret.example", json.dumps(misp))
            self.assertEqual(misp["distribution"], "1")

            csv_text = build_ioc_csv(self.database, self.case, tlp="green")
            self.assertNotIn("secret.example", csv_text)
            self.assertNotIn("secret.bin", csv_text)
            rows = list(csv.reader(io.StringIO(csv_text)))
            self.assertEqual(rows[0][-2:], ["tlp", "distribution"])
            self.assertTrue(all(row[-2:] == ["green", "community"] for row in rows[1:]))

            # Authorising the release does not re-label RED content as GREEN.
            authorised = build_stix(self.database, self.case, tlp="green", allow_restricted=True)
            self.assertIn("secret.example", json.dumps(authorised["bundle"]))
            self.assertEqual(authorised["tlp"], "red")
            self.assertEqual(authorised["distribution"], "none")
            marking = next(item for item in authorised["bundle"]["objects"]
                           if item["type"] == "marking-definition")
            self.assertEqual(marking["definition"], {"tlp": "red"})
            self.assertTrue(all(
                item.get("object_marking_refs") == [TLP["red"][0]]
                for item in authorised["bundle"]["objects"]
                if item["type"] not in ("marking-definition", "identity")
                or item.get("identity_class") == "organization"
            ))

            misp = build_misp(self.database, self.case, tlp="green", allow_restricted=True)["Event"]
            self.assertIn("secret.example", json.dumps(misp))
            self.assertEqual(misp["Tag"][0], {"name": "tlp:red"})
            self.assertEqual(misp["distribution"], "0")

            rows = list(csv.reader(io.StringIO(
                build_ioc_csv(self.database, self.case, tlp="green", allow_restricted=True)
            )))
            self.assertTrue(any(row[1] == "secret.example" for row in rows[1:]))
            self.assertTrue(all(row[-2:] == ["red", "none"] for row in rows[1:]))

            with self.assertRaises(ValidationError):
                build_stix(self.database, self.case, tlp="green",
                           distribution="community", allow_restricted=True)
        self._with_restricted_records(check)

    def test_red_package_requires_explicit_authorisation(self):
        with self.assertRaises(ValidationError):
            build_stix(self.database, self.case, tlp="red")
        with self.assertRaises(ValidationError):
            build_misp(self.database, self.case, tlp="red")
        with self.assertRaises(ValidationError):
            build_ioc_csv(self.database, self.case, tlp="red")
        result = build_stix(self.database, self.case, tlp="red", allow_restricted=True)
        marking = next(item for item in result["bundle"]["objects"] if item["type"] == "marking-definition")
        self.assertEqual(marking["definition"], {"tlp": "red"})
        self.assertEqual(result["distribution"], "none")
        self.assertEqual(build_misp(self.database, self.case, tlp="red", allow_restricted=True)["Event"]["distribution"], "0")


if __name__ == "__main__":
    unittest.main()
