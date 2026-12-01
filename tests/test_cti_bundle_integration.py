"""Cross-module integration and negative matrix for the offline CTI bundle domain (T009).

The ten public verbs (inventariar, indexar, comparar, validar, verificar,
classificar, explicar, exportar, gerar relatório and acompanhar) are composed
here in one end-to-end flow over a hand-crafted, in-memory STIX 2.1-shaped
bundle. The same bundle is supplied as a mapping, as a ``CtiBundle`` and as
JSON text/bytes where a module accepts those shapes, so the composition is
exercised through the documented boundaries rather than through private state.

The negative matrix fails closed for: a malformed bundle, a cyclic STIX
relationship, an oversized source, unknown fields (module and HTTP boundaries)
and any use of a socket. A tampered bundle is also rejected by the integrity
check. No network, subprocess, database write or execution of input is involved;
the only file writes happen inside a ``tempfile.TemporaryDirectory``.

The HTTP-boundary negative is active and fails hard: it reads the live
``api.ROUTES`` table instead of grepping ``api.py`` source text, so a missing
route can no longer turn the whole HTTP negative into a silent skip. The
network guard proves every patched entry point is armed (including the
dynamic-import route) before the flow runs, and proves the originals are
restored afterwards.
"""

from __future__ import annotations

import builtins
import copy
import json
import re
import socket
import os
import tempfile
import unittest
import urllib.request
from pathlib import Path

from garbage_intel import (
    api,
    cti_bundle_compare,
    cti_bundle_integrity,
    cti_bundle_inventory,
    cti_bundle_model,
    cti_bundle_reader,
    cti_bundle_reporting,
)
from garbage_intel.cti_bundle_model import CtiLimitError, ValidationError
from garbage_intel.errors import ModuleDisabledError

# macOS: the temp dir is /var/..., a symlink to /private/var/...; the
# modules return resolved paths, so create temp dirs under the resolved base.
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())


_MODULES = (
    cti_bundle_model,
    cti_bundle_inventory,
    cti_bundle_compare,
    cti_bundle_integrity,
    cti_bundle_reporting,
    cti_bundle_reader,
)


# Pinned canaries. They are derived from the fixture and the shared canonical
# form; a change to the fixture or to canonicalisation must update them on
# purpose, never by accident.
_EXPECTED_BUNDLE_ID = "f5e3edc06ca66d5b9e1e0ebb8718b5c1e335a35c0ac2b66ffd974eaa6c81276b"
_EXPECTED_HEAD = "sha256:5d1205398304aade2c39b9b9b610ef73ac0281304bb0df5b1377411ae7bd7c9f"
_EXPECTED_INDICATOR_ID = "e670446372835583c3a8e5d3738a160ee99a8635228a9131fdf56578ffe5a335"


# ---------------------------------------------------------------------------
# synthetic fixtures (in memory only; no files, network or execution of input)
# ---------------------------------------------------------------------------

_INDICATOR_ID = "indicator--10000000-0000-4000-8000-000000000001"
_MALWARE_ID = "malware--20000000-0000-4000-8000-000000000002"
_RELATIONSHIP_ID = "relationship--30000000-0000-4000-8000-000000000003"
_DOMAIN_ID = "domain-name--40000000-0000-4000-8000-000000000004"
_NEW_INDICATOR_ID = "indicator--50000000-0000-4000-8000-000000000005"


def _indicator(*, confidence: int = 70) -> dict:
    """One allowlisted STIX indicator with every mandatory SDO field."""
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _INDICATOR_ID,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "Malicious domain indicator",
        "description": "Operator-supplied indicator used by the integration fixture.",
        "indicator_types": ["malicious-activity"],
        "pattern": "[domain-name:value = 'evil.example']",
        "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z",
        "confidence": confidence,
        "labels": ["integration-test"],
    }


def _malware() -> dict:
    return {
        "type": "malware",
        "spec_version": "2.1",
        "id": _MALWARE_ID,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "Example RAT",
        "malware_types": ["remote-access-trojan"],
        "is_family": True,
    }


def _relationship(*, source: str = _INDICATOR_ID, target: str = _MALWARE_ID,
                  identifier: str = _RELATIONSHIP_ID) -> dict:
    return {
        "type": "relationship",
        "spec_version": "2.1",
        "id": identifier,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "relationship_type": "indicates",
        "source_ref": source,
        "target_ref": target,
    }


def _domain() -> dict:
    return {"type": "domain-name", "id": _DOMAIN_ID, "value": "evil.example"}


def _bundle() -> dict:
    """The clean, spec-shaped fixture used by the end-to-end flow."""
    return {
        "source": "integration-fixture",
        "objects": [_indicator(), _malware(), _relationship()],
        "collections": {"traffic": [_domain()]},
        "declared_digests": {},
    }


def _changed_bundle() -> dict:
    """A second snapshot with one edited and one added object."""
    data = _bundle()
    data["objects"] = [
        _indicator(confidence=95),
        _malware(),
        _relationship(),
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": _NEW_INDICATOR_ID,
            "created": "2026-01-02T00:00:00.000Z",
            "modified": "2026-01-02T00:00:00.000Z",
            "name": "Second indicator",
            "pattern": "[ipv4-addr:value = '192.0.2.10']",
            "pattern_type": "stix",
            "valid_from": "2026-01-02T00:00:00Z",
        },
    ]
    return data


def _reordered_bundle() -> dict:
    """Logically identical input with different key and record order."""
    data = _bundle()
    data["objects"] = [
        {key: data["objects"][index][key]
         for key in reversed(list(data["objects"][index]))}
        for index in (2, 0, 1)
    ]
    data["collections"] = {"traffic": [{key: _domain()[key] for key in reversed(list(_domain()))}]}
    return data


class _NetworkGuard:
    """Fail on socket/urllib use or denylisted lazy imports; restore on exit.

    Static import scanning alone cannot see ``__import__`` (used legitimately
    for sibling CTI modules), so the guard also intercepts lazy imports of
    network modules at runtime. Every patched entry point has a canary in
    :meth:`NegativeTests.test_socket_guard_fails_on_any_network_use`.
    """

    _DENIED_IMPORT_ROOTS = frozenset(
        {"socket", "subprocess", "urllib", "requests", "http"}
    )

    def __enter__(self) -> "_NetworkGuard":
        self._targets = (
            (socket, "socket"),
            (socket, "create_connection"),
            (socket, "getaddrinfo"),
            (socket, "socketpair"),
            (socket, "create_server"),
            (urllib.request, "urlopen"),
        )
        self._originals = tuple(
            (module, name, getattr(module, name)) for module, name in self._targets
        )
        self._original_import = builtins.__import__

        def blocked(*args, **kwargs):
            raise AssertionError("network use is forbidden in CTI integration tests")

        def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
            root = name.split(".", 1)[0] if isinstance(name, str) else ""
            if root in self._DENIED_IMPORT_ROOTS:
                raise AssertionError(
                    f"network-related import is forbidden in CTI integration tests: {name}"
                )
            return self._original_import(name, globals, locals, fromlist, level)

        for module, name in self._targets:
            setattr(module, name, blocked)  # type: ignore[assignment]
        builtins.__import__ = guarded_import  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        for module, name, original in self._originals:
            setattr(module, name, original)  # type: ignore[assignment]
        builtins.__import__ = self._original_import  # type: ignore[assignment]
        return False

    def assert_restored(self, test_case: unittest.TestCase) -> None:
        """Prove the guard left no global patch behind for later tests."""
        for module, name, original in self._originals:
            test_case.assertIs(getattr(module, name), original)
        test_case.assertIs(builtins.__import__, self._original_import)


_CTI_API_HANDLERS = (
    "inventory", "validate", "compare", "integrity", "explain",
    "export", "report", "index", "track",
)


def _registered_cti_api_handlers() -> set[str]:
    """Handler names actually registered under ``/api/cti-bundle/*``."""
    return {
        name
        for method, pattern, name, limit in api.ROUTES
        if pattern.pattern.startswith("^/api/cti-bundle/")
    }


def _reason_codes(lines: object) -> list[str]:
    """Extract stable reason codes from either issue format used by the verbs.

    The shared model emits ``CODE: detail``; validation/integrity emit
    ``record[i]: reason=CODE detail=...``. Both must be checked by code, not by
    fragile substring matching on free-form detail text.
    """
    codes: list[str] = []
    for line in lines:  # type: ignore[union-attr]
        text = str(line)
        match = re.search(r"reason=([A-Za-z][A-Za-z0-9_]*)", text)
        codes.append(match.group(1) if match else cti_bundle_model.reason(text))
    return codes


# ---------------------------------------------------------------------------
# end-to-end composition
# ---------------------------------------------------------------------------


class EndToEndTests(unittest.TestCase):
    def _flow(self) -> None:
        data = _bundle()
        original = copy.deepcopy(data)

        # 1. shared model: one canonical form for every documented input.
        coerced = cti_bundle_model.coerce_bundle(data)
        self.assertEqual(coerced.source, "integration-fixture")
        self.assertEqual(len(coerced.objects), 3)
        self.assertEqual(list(coerced.collections), ["traffic"])
        self.assertEqual(len(coerced.collections["traffic"]), 1)
        self.assertEqual(coerced.declared_digests, {})
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(json.dumps(data)))
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(json.dumps(data).encode("utf-8")))
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(coerced))
        self.assertEqual(
            cti_bundle_model.stable_id(data["objects"][0]),
            _EXPECTED_INDICATOR_ID,
        )
        self.assertEqual(
            cti_bundle_model.stable_id(data["objects"][0]),
            cti_bundle_model.stable_id(
                {key: data["objects"][0][key] for key in reversed(list(data["objects"][0]))}
            ),
        )
        self.assertEqual(data, original)  # coercion never mutates caller input

        # 2. inventariar: stable deduplicated catalogue with provenance.
        inventory = cti_bundle_inventory.inventory_cti(data)
        self.assertTrue(inventory.valid, inventory["issues"])
        self.assertEqual(inventory["schema"], cti_bundle_inventory.INVENTORY_SCHEMA)
        self.assertEqual(inventory["version"], 1)
        self.assertEqual(inventory["issues"], [])
        self.assertEqual(
            inventory["totals"],
            {"objects_in": 4, "objects_out": 4, "collections": 1, "duplicates": 0,
             "id_conflicts": 0, "skipped": 0, "issues": 0, "notes": 3},
        )
        self.assertEqual(len(inventory["catalog"]), 4)
        self.assertEqual(
            inventory["by_type"],
            {
                "domain-name": [_DOMAIN_ID],
                "indicator": [_INDICATOR_ID],
                "malware": [_MALWARE_ID],
                "relationship": [_RELATIONSHIP_ID],
            },
        )
        self.assertEqual(
            sorted(
                (row["object_id"], tuple(row["provenance"]))
                for row in inventory["catalog"]
            ),
            [
                (_DOMAIN_ID, ("bundle:integration-fixture", "collection:traffic")),
                (_INDICATOR_ID, ("bundle:integration-fixture",)),
                (_MALWARE_ID, ("bundle:integration-fixture",)),
                (_RELATIONSHIP_ID, ("bundle:integration-fixture",)),
            ],
        )
        self.assertEqual(
            [cti_bundle_model.reason(note) for note in inventory["notes"]],
            ["DEDUPLICATED_BY_ID", "NO_PEOPLE_FIELDS", "PROVENANCE_BY_FIELD"],
        )
        self.assertEqual(inventory.as_dict(), cti_bundle_inventory.inventory_cti(_reordered_bundle()).as_dict())
        self.assertEqual(inventory.as_dict(), json.loads(json.dumps(inventory)))

        # 3. classificar: deterministic types with reason codes, never attribution.
        classified = cti_bundle_inventory.classify_cti(data)
        self.assertTrue(classified.valid, classified["issues"])
        self.assertEqual(classified["schema"], cti_bundle_inventory.CLASSIFICATION_SCHEMA)
        self.assertEqual(classified["totals"]["objects"], 4)
        self.assertEqual(classified["totals"]["by_family"], {"stix": 4})
        self.assertEqual(len(classified["classification"]), 4)
        self.assertEqual(
            sorted(row["object_type"] for row in classified["classification"]),
            ["domain-name", "indicator", "malware", "relationship"],
        )
        self.assertEqual(
            {row["family"] for row in classified["classification"]}, {"stix"}
        )
        self.assertEqual(
            classified["reason_codes"],
            {
                "CLASSIFICATION_NOT_ATTRIBUTION": 4,
                "STIX_PATTERN_FIELD": 1,
                "STIX_REFERENCE_FIELDS": 1,
                "STIX_SCO_TYPE": 1,
                "STIX_SDO_TYPE": 2,
                "STIX_SRO_TYPE": 1,
                "STIX_TYPE_DECLARED": 4,
            },
        )
        self.assertEqual(classified.as_dict(), cti_bundle_inventory.classify_cti(_reordered_bundle()).as_dict())

        # 4. indexar: deterministic JSON sidecar, queryable without SQL.
        built = cti_bundle_inventory.index_cti(data)
        self.assertTrue(built.valid, built.issues)
        document = built.value
        self.assertEqual(document["schema"], cti_bundle_inventory.INDEX_SCHEMA)
        self.assertEqual(document["version"], 1)
        self.assertEqual(
            document["totals"],
            {"objects": 4, "fields": 17, "families": 1, "issues": 0, "notes": 3},
        )
        self.assertEqual(document["digest"], "6d98f3f1147b1558511cd584df25d69597f49c5137a7a90493c0f8f0374f0602")
        self.assertEqual(len(document["objects"]), 4)
        self.assertEqual(
            set(document["by_type"]),
            {"domain-name", "indicator", "malware", "relationship"},
        )
        self.assertEqual(
            json.dumps(document, sort_keys=True),
            json.dumps(cti_bundle_inventory.index_cti(_reordered_bundle()).value, sort_keys=True),
        )
        queried = cti_bundle_inventory.query_cti_index(built, type="indicator")
        self.assertTrue(queried.valid, queried.issues)
        self.assertEqual(queried.totals, {"matches": 1, "returned": 1, "limit": 50})
        self.assertEqual([row["object_id"] for row in queried.value], [_INDICATOR_ID])
        self.assertEqual([row["object_id"] for row in queried.value], sorted(row["object_id"] for row in queried.value))
        # Four stix records match, so limit=2 must actually truncate: an
        # implementation that ignores `limit` cannot pass these exact totals.
        limited = cti_bundle_inventory.query_cti_index(built, family="stix", limit=2)
        self.assertTrue(limited.valid, limited.issues)
        self.assertEqual(limited.totals, {"matches": 4, "returned": 2, "limit": 2})
        self.assertEqual(
            [row["object_id"] for row in limited.value],
            [_DOMAIN_ID, _INDICATOR_ID],
        )
        with tempfile.TemporaryDirectory() as tmp:
            written = cti_bundle_inventory.write_cti_index(
                built, str(Path(tmp) / "index.json"), tmp
            )
            self.assertEqual(Path(written.value).name, "index.json")
            self.assertTrue(Path(written.value).is_relative_to(tmp))
            self.assertEqual(written.totals, {"bytes": 8266, "objects": 4})
            self.assertTrue(written.valid, written.issues)
            read_back = cti_bundle_inventory.read_cti_index(written.value, tmp)
            self.assertEqual(read_back.totals, written.totals)
            self.assertEqual(
                json.dumps(read_back.value, sort_keys=True),
                json.dumps(document, sort_keys=True),
            )

        # 5. comparar: added/removed/changed by declared stable identity.
        comparison = cti_bundle_compare.compare_cti_bundles(data, _changed_bundle())
        self.assertTrue(comparison.valid, comparison.issues)
        self.assertEqual(comparison["summary"]["verdict"], "changed")
        self.assertEqual(
            comparison.totals,
            {"objects_added": 1, "objects_removed": 0, "objects_changed": 1,
             "collections_added": 0, "collections_removed": 0,
             "collections_changed": 0, "entries_reported": 2},
        )
        self.assertEqual(
            comparison.as_dict(),
            cti_bundle_compare.compare_cti_bundles(_reordered_bundle(), _changed_bundle()).as_dict(),
        )
        same = cti_bundle_compare.compare_cti_bundles(data, _reordered_bundle())
        self.assertEqual(same["summary"]["verdict"], "unchanged")
        self.assertEqual(
            same.totals,
            {"objects_added": 0, "objects_removed": 0, "objects_changed": 0,
             "collections_added": 0, "collections_removed": 0,
             "collections_changed": 0, "entries_reported": 0},
        )

        # 6. detectar alterações: bounded before/after verdicts.
        changes = cti_bundle_compare.detect_cti_changes(data, _changed_bundle())
        self.assertTrue(changes.valid, changes.issues)
        self.assertEqual(
            changes["verdicts"],
            {"objects": "changed", "collections": "unchanged", "overall": "changed"},
        )
        self.assertEqual(
            changes["totals"],
            {"added": 1, "removed": 0, "changed": 1, "unchanged": 3,
             "verdicts_reported": 5, "verdicts_truncated": 0},
        )
        self.assertEqual(len(changes["changes"]), 5)
        self.assertEqual(changes["changes"][0]["category"], "object")
        self.assertEqual(changes["changes"][0]["id"], _INDICATOR_ID)
        self.assertEqual(changes["changes"][0]["verdict"], "changed")
        self.assertEqual(changes["changes"][0]["reason"], "OBJECT_CHANGED")

        # 7. correlacionar: direct object links only, with provenance.
        correlation = cti_bundle_compare.correlate_cti_records(data)
        self.assertTrue(correlation.valid, correlation.issues)
        self.assertEqual(
            correlation.totals,
            {"records": 4, "links": 1, "links_total": 1, "links_truncated": 0,
             "dangling": 0, "person_records": 0, "person_links_skipped": 0,
             "links_by_kind": {"stix_relationship": 1},
             "links_by_field": {"relationship.source_ref->target_ref": 1}},
        )
        self.assertEqual(len(correlation["links"]), 1)
        link = correlation["links"][0]
        self.assertEqual(link["from"], f"stix:{_INDICATOR_ID}")
        self.assertEqual(link["to"], f"stix:{_MALWARE_ID}")
        self.assertEqual(link["kind"], "stix_relationship")
        self.assertEqual(link["field"], "relationship.source_ref->target_ref")
        self.assertEqual(link["reason"], "STIX_RELATIONSHIP_PRESENT")
        self.assertEqual(link["relationship_type"], "indicates")
        self.assertEqual(link["provenance"]["source"], "integration-fixture")
        self.assertEqual(link["provenance"]["format"], "stix")
        self.assertEqual(link["provenance"]["identity"], "declared")

        # 8. validar: the allowlisted fixture is schema-clean.
        validation = cti_bundle_integrity.validate_cti(data)
        self.assertTrue(validation.valid, validation.issues)
        self.assertEqual(validation.reason_counts, {})
        self.assertEqual(
            validation.totals,
            {"records": 3, "invalid_records": 0, "valid_records": 3,
             "unresolved_references": 0, "bundle_id": _EXPECTED_BUNDLE_ID},
        )
        self.assertEqual(validation.totals["invalid_records"], 0)
        self.assertEqual(validation.totals["valid_records"], 3)
        self.assertEqual(
            validation.notes,
            [
                "Schema validation checks structure only; it does not establish authenticity.",
                "Offline: no network, no file writes and no execution of supplied data.",
            ],
        )
        self.assertEqual(validation.as_dict(), cti_bundle_integrity.validate_cti(data).as_dict())

        # 9. verificar integridade: hash chain, not a signature.
        seal = cti_bundle_integrity.seal_cti(data)
        self.assertTrue(seal.valid, seal.issues)
        self.assertEqual(seal.count, 3)
        self.assertEqual(seal.bundle_id, _EXPECTED_BUNDLE_ID)
        self.assertEqual(seal.head, _EXPECTED_HEAD)
        self.assertEqual(seal.totals["chain_entries"], 3)
        self.assertEqual(seal.totals["bytes_hashed"], 1089)
        verified = cti_bundle_integrity.verify_cti_integrity(data, seal)
        self.assertTrue(verified.valid, verified.issues)
        self.assertIsNone(verified.first_mismatch)
        self.assertIsNone(verified.first_mismatch_index)
        self.assertEqual(verified.totals["records_verified"], 3)
        self.assertEqual(verified.totals["head"], seal.head)
        self.assertEqual(verified.totals["issues"], 0)
        notes = " ".join(verified.notes)
        self.assertEqual(len(verified.notes), 5)
        self.assertIn("not a digital signature", notes.lower())
        self.assertIn("not a trusted timestamp", notes.lower())
        self.assertEqual(
            verified.as_dict(),
            cti_bundle_integrity.verify_cti_integrity(data, seal).as_dict(),
        )

        # 10. explicar: sourced statements with reason codes, no inferred cause.
        explanation = cti_bundle_reporting.explain_cti(data)
        self.assertEqual(explanation["format"], cti_bundle_reporting.FORMAT_EXPLANATION)
        self.assertEqual(explanation["format_version"], 1)
        self.assertEqual(explanation["statement_count"], 6)
        self.assertEqual(len(explanation["statements"]), 6)
        self.assertEqual(
            explanation["reason_codes"],
            ["NO_CAUSAL_INFERENCE", "NO_PEOPLE_CORRELATION", "PEOPLE_FIELDS_OMITTED", "RECORD_PRESENT"],
        )
        self.assertEqual(
            explanation["limitations"],
            [
                "Statements describe the supplied data only; no causal relationship is inferred.",
                "People and account fields were omitted from the explanation.",
                "Correlations join declared object references only, never people.",
            ],
        )
        self.assertEqual(
            [statement["reason_codes"] for statement in explanation["statements"]],
            [
                ["RECORD_PRESENT"], ["RECORD_PRESENT"], ["RECORD_PRESENT"],
                ["NO_CAUSAL_INFERENCE"], ["PEOPLE_FIELDS_OMITTED"],
                ["NO_PEOPLE_CORRELATION"],
            ],
        )
        for statement in explanation["statements"]:
            self.assertEqual(
                set(statement),
                {"kind", "text", "subject", "predicate", "value", "reason_codes", "provenance"},
            )
            self.assertTrue(statement["reason_codes"])
            self.assertTrue(statement["provenance"])
        self.assertEqual(explanation, cti_bundle_reporting.explain_cti(data))

        # 11. exportar: deterministic, escaped, people-free text formats.
        self.assertEqual(cti_bundle_reporting.FORMATS, ("json", "jsonl", "csv", "markdown", "stix"))
        for fmt in cti_bundle_reporting.FORMATS:
            with self.subTest(format=fmt):
                exported = cti_bundle_reporting.export_cti(data, format=fmt)
                self.assertEqual(
                    set(exported),
                    {"columns", "content", "format", "format_version",
                     "reason_codes", "row_count", "truncated"},
                )
                self.assertEqual(exported["format"], fmt)
                self.assertEqual(exported["format_version"], 1)
                self.assertFalse(exported["truncated"])
                self.assertIsInstance(exported["content"], str)
                self.assertTrue(exported["content"])
                self.assertEqual(exported["content"], cti_bundle_reporting.export_cti(data, format=fmt)["content"])
        json_text = json.dumps(cti_bundle_reporting.export_cti(data, format="json"))
        for person_field in ("author", "username", "email"):
            self.assertNotIn(person_field, json_text)

        # 12. gerar relatório: validated sections and a generated method text.
        report = cti_bundle_reporting.cti_report_sections(data, sections="all")
        self.assertEqual(list(report["order"]), list(cti_bundle_reporting.SECTIONS))
        self.assertEqual(set(report["sections"]), set(cti_bundle_reporting.SECTIONS))
        self.assertEqual(len(report["sections"]), 10)
        self.assertEqual(report["section_count"], 10)
        self.assertFalse(report["truncated"])
        method = report["method_statement"]
        self.assertIn(f"{len(data['objects'])} CTI records", method)
        self.assertIn("No network access", method)
        self.assertIn("no causal relationship", method.lower())
        self.assertEqual(report, cti_bundle_reporting.cti_report_sections(_reordered_bundle(), sections="all"))
        rendered = cti_bundle_reporting.render_cti_report(data, format="json")
        self.assertIsInstance(rendered, str)
        self.assertTrue(rendered.lstrip().startswith("{"))
        self.assertEqual(json.loads(rendered), report)

        # 13. acompanhar: compare supplied snapshots only, no scheduler/network.
        tracked = cti_bundle_reporting.track_cti([data, _changed_bundle()])
        self.assertEqual(tracked["check_count"], 1)
        self.assertEqual(len(tracked["checks"]), 1)
        self.assertEqual(len(tracked["changes"]), 7)
        self.assertFalse(tracked["truncated"])
        self.assertEqual(tracked["reason_codes"], ["CHANGE_OBSERVED"])
        self.assertEqual(
            tracked["notes"],
            [
                "Offline comparison of supplied snapshots only; no scheduler, polling or network access.",
                "No cause is inferred for any recorded difference.",
                "Correlations join declared object references only, never people.",
            ],
        )
        self.assertEqual(tracked, cti_bundle_reporting.track_cti([data, _changed_bundle()]))

        self.assertEqual(data, original)  # no verb mutated the caller's bundle

    def test_end_to_end_flow(self) -> None:
        self._flow()

    def test_every_file_write_is_inside_a_temporary_directory(self) -> None:
        with tempfile.TemporaryDirectory() as container:
            root = Path(container)
            tmp = root / "workspace"
            tmp.mkdir()
            outside = root / "outside"
            outside.mkdir()

            index = cti_bundle_inventory.index_cti(_bundle())
            written = cti_bundle_inventory.write_cti_index(
                index, str(tmp / "index.json"), str(tmp)
            )
            self.assertEqual(Path(written.value), tmp / "index.json")
            self.assertTrue(Path(written.value).is_file())
            self.assertEqual(
                [path.relative_to(tmp).as_posix() for path in tmp.rglob("*")],
                ["index.json"],
            )
            self.assertEqual(list(outside.rglob("*")), [])
            self.assertEqual([path for path in root.iterdir() if path.is_file()], [])


# ---------------------------------------------------------------------------
# negative matrix
# ---------------------------------------------------------------------------


class NegativeTests(unittest.TestCase):
    def test_malformed_bundle_fails_closed(self) -> None:
        # Malformed JSON text is a reason-coded argument error at the model.
        with self.assertRaises(ValidationError) as caught:
            cti_bundle_model.coerce_bundle("{not json")
        self.assertEqual(str(caught.exception), "INVALID_JSON: bundle JSON")

        # Malformed *records* become issues instead of escaping as exceptions.
        malformed = {"objects": [{"type": 7, "id": 5}, {"type": "indicator"}]}
        reported = cti_bundle_integrity.validate_cti(malformed)
        self.assertFalse(reported.valid)
        self.assertEqual(
            _reason_codes(reported.issues),
            ["FIELD_TYPE_INVALID", "FIELD_TYPE_INVALID", "MISSING_REQUIRED_FIELD"],
        )
        self.assertEqual(
            reported.reason_counts,
            {"FIELD_TYPE_INVALID": 2, "MISSING_REQUIRED_FIELD": 1},
        )
        self.assertEqual(reported.totals["records"], 2)
        self.assertEqual(reported.totals["invalid_records"], 2)
        self.assertEqual(reported.totals["valid_records"], 0)
        self.assertEqual(reported.as_dict()["reason_counts"], dict(reported.reason_counts))

        # Unknown top-level fields never enter the shared model.
        with self.assertRaises(ValidationError) as unknown:
            cti_bundle_model.coerce_bundle({"objects": [], "future_api_field": "value"})
        self.assertEqual(str(unknown.exception), "UNKNOWN_FIELD: future_api_field")

        # An invalid argument type still fails closed as a TypeError.
        with self.assertRaisesRegex(TypeError, "source must be a CtiBundle"):
            cti_bundle_model.coerce_bundle(123)

    def test_cyclic_relationship_fails_closed(self) -> None:
        cycle_id = "relationship--60000000-0000-4000-8000-000000000006"
        reverse_id = "relationship--70000000-0000-4000-8000-000000000007"
        data = _bundle()
        data["objects"] = [
            _indicator(),
            _malware(),
            _relationship(source=_INDICATOR_ID, target=_MALWARE_ID, identifier=cycle_id),
            _relationship(source=_MALWARE_ID, target=_INDICATOR_ID, identifier=reverse_id),
        ]
        original = copy.deepcopy(data)

        reported = cti_bundle_integrity.validate_cti(data)
        self.assertFalse(reported.valid)
        self.assertEqual(reported.reason_counts, {"RELATIONSHIP_CYCLE": 1})

        # Correlation emits direct edges only: a cycle must terminate with the
        # exact two declared edges, never an unbounded walk.
        links = cti_bundle_compare.correlate_cti_records(data)
        self.assertTrue(links.valid, links.issues)
        self.assertEqual(links.totals["records"], 5)
        self.assertEqual(links.totals["links"], 2)
        self.assertEqual(links.totals["links_total"], 2)
        self.assertEqual(links.totals["links_truncated"], 0)
        self.assertEqual(links.totals["links_by_kind"], {"stix_relationship": 2})
        self.assertEqual(len(links["links"]), 2)
        self.assertEqual(data, original)

    def test_oversized_source_fails_closed(self) -> None:
        huge_text = "x" * (cti_bundle_model.MAX_BYTES + 1)
        with self.assertRaises(CtiLimitError) as caught:
            cti_bundle_model.coerce_bundle(huge_text.encode("utf-8"))
        self.assertEqual(caught.exception.kind, "bytes")
        self.assertEqual(caught.exception.value, cti_bundle_model.MAX_BYTES + 1)
        self.assertEqual(caught.exception.limit, cti_bundle_model.MAX_BYTES)

        too_many = {"objects": [{"type": "x", "id": f"x--{index}"} for index in range(cti_bundle_model.MAX_OBJECTS + 1)]}
        with self.assertRaises(CtiLimitError) as count_caught:
            cti_bundle_model.coerce_bundle(too_many)
        self.assertEqual(count_caught.exception.kind, "objects")
        self.assertEqual(count_caught.exception.value, cti_bundle_model.MAX_OBJECTS + 1)
        self.assertEqual(count_caught.exception.limit, cti_bundle_model.MAX_OBJECTS)

    def test_tampered_bundle_fails_closed(self) -> None:
        data = _bundle()
        seal = cti_bundle_integrity.seal_cti(data)
        tampered = copy.deepcopy(data)
        tampered["objects"][0]["confidence"] = 100
        verified = cti_bundle_integrity.verify_cti_integrity(tampered, seal)
        self.assertFalse(verified.valid)
        self.assertEqual(verified.first_mismatch, 0)
        self.assertEqual(verified.first_mismatch_index, 0)
        self.assertEqual(
            _reason_codes(verified.issues),
            ["HEAD_MISMATCH", "BUNDLE_ID_MISMATCH", "CHAIN_MISMATCH"],
        )
        self.assertEqual(verified.totals["records_verified"], 0)
        self.assertEqual(verified.totals["issues"], 3)
        self.assertNotEqual(verified.totals["head"], seal.head)
        self.assertEqual(verified.as_dict()["first_mismatch"], 0)

    def test_unknown_fields_fail_closed(self) -> None:
        built = cti_bundle_inventory.index_cti(_bundle())
        with self.assertRaisesRegex(ValidationError, "future_api_field"):
            cti_bundle_inventory.query_cti_index(built, future_api_field="value")

        with self.assertRaisesRegex(ValidationError, "not-a-section"):
            cti_bundle_reporting.cti_report_sections(_bundle(), sections="all,not-a-section")
        with self.assertRaisesRegex(ValidationError, "xml"):
            cti_bundle_reporting.export_cti(_bundle(), format="xml")
        with self.assertRaisesRegex(ValidationError, "future_api_field"):
            cti_bundle_model.coerce_bundle({"objects": [], "future_api_field": 1})

    def test_api_unknown_fields_fail_closed(self) -> None:
        """Re-check the gates at the HTTP boundary, now that T007 is integrated.

        Route registration is asserted against the live ``api.ROUTES`` table;
        there is deliberately no skip path. A missing or renamed CTI route is
        a hard failure, not a silently vanished negative test.
        """
        self.assertEqual(
            _registered_cti_api_handlers(),
            {f"api_cti_bundle_{name}" for name in _CTI_API_HANDLERS},
        )

        class Probe:
            def __init__(self, disabled: bool = False) -> None:
                self.disabled = disabled
                self.modules: list[str] = []

            def _module(self, module_id: str) -> None:
                self.modules.append(module_id)
                if self.disabled:
                    raise ModuleDisabledError(module_id)

            def _json(self, status, payload) -> None:  # pragma: no cover
                raise AssertionError("a rejected payload must not be served")

        for name in _CTI_API_HANDLERS:
            with self.subTest(route=name):
                handler = getattr(api.RequestHandler, f"api_cti_bundle_{name}")
                disabled_probe = Probe(disabled=True)
                with self.assertRaises(ModuleDisabledError):
                    handler(disabled_probe, None, {}, {"bundle": _bundle()})
                self.assertEqual(disabled_probe.modules, ["cti-exchange"])

                unknown_probe = Probe()
                with self.assertRaisesRegex(api.ValidationError, "future_api_field"):
                    handler(unknown_probe, None, {}, {"future_api_field": "value"})
                self.assertEqual(unknown_probe.modules, ["cti-exchange"])

        # Nested gates are active too: a valid top-level envelope must not smuggle
        # an unsupported value through a permitted nested field.
        nested_cases = (
            ("index-query", "api_cti_bundle_index",
             {"bundle": _bundle(), "query": {"future_index_field": "x"}}, "future_index_field"),
            ("report-sections", "api_cti_bundle_report",
             {"bundle": _bundle(), "sections": "not-a-section"}, "sections"),
            ("export-format", "api_cti_bundle_export",
             {"bundle": _bundle(), "format": "xml"}, "format"),
            ("track-snapshots", "api_cti_bundle_track", {"snapshots": []}, "snapshots"),
            ("integrity-algorithm", "api_cti_bundle_integrity",
             {"bundle": _bundle(), "algorithm": "md5"}, "algorithm"),
        )
        for label, handler_name, payload, offending in nested_cases:
            with self.subTest(nested=label):
                probe = Probe()
                with self.assertRaisesRegex(api.ValidationError, offending):
                    getattr(api.RequestHandler, handler_name)(probe, None, {}, payload)
                self.assertEqual(probe.modules, ["cti-exchange"])

    def test_socket_guard_fails_on_any_network_use(self) -> None:
        pattern = re.compile(
            r"^\s*(?:import|from)\s+(?:socket|subprocess|urllib|requests|http\.client)\b",
            re.MULTILINE,
        )
        dynamic_import = re.compile(r"__import__\(\s*['\"]([^'\"]+)['\"]")
        for module in _MODULES:
            text = Path(module.__file__).read_text(encoding="utf-8")
            with self.subTest(module=module.__name__):
                self.assertIsNone(pattern.search(text))
                for forbidden in (
                    "eval(", "exec(", "os.system(", "Popen(",
                    "socketpair", "create_server", "HTTPConnection",
                ):
                    self.assertNotIn(forbidden, text)
                # A dynamic import is allowed only for sibling CTI modules; a
                # network module reached through __import__ must fail the scan.
                for target in dynamic_import.findall(text):
                    self.assertTrue(
                        target.startswith("garbage_intel.cti_bundle_"),
                        f"unexpected dynamic import in {module.__name__}: {target}",
                    )

        with _NetworkGuard() as guard:
            # Canaries: prove every patched entry point is armed before the
            # flow runs, so a broken patch cannot be a silent false positive.
            canaries = (
                ("socket.socket", lambda: socket.socket()),
                ("socket.create_connection", lambda: socket.create_connection(("127.0.0.1", 1))),
                ("socket.getaddrinfo", lambda: socket.getaddrinfo("example.test", 80)),
                ("socket.socketpair", lambda: socket.socketpair()),
                ("socket.create_server", lambda: socket.create_server(("127.0.0.1", 0))),
                ("urllib.request.urlopen", lambda: urllib.request.urlopen("http://example.test")),
                ("__import__('socket')", lambda: builtins.__import__("socket")),
            )
            for label, canary in canaries:
                with self.subTest(canary=label):
                    with self.assertRaisesRegex(AssertionError, "forbidden"):
                        canary()

            EndToEndTests("test_end_to_end_flow").test_end_to_end_flow()
            EndToEndTests(
                "test_every_file_write_is_inside_a_temporary_directory"
            ).test_every_file_write_is_inside_a_temporary_directory()

        # The guard must leave no global patch behind for later tests.
        guard.assert_restored(self)


if __name__ == "__main__":
    unittest.main()
