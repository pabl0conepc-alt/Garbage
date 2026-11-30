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

The HTTP-boundary negative is active because the ``/api/cti-bundle/*`` routes
are integrated (T007): it reads the live route table instead of grepping
``api.py`` source text. If those routes are not yet present the single API test
skips with an explicit note; the module-boundary unknown-field gate stays active
either way.
"""

from __future__ import annotations

import copy
import json
import re
import socket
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
    cti_bundle_reporting,
)
from garbage_intel.cti_bundle_model import CtiLimitError, ValidationError
from garbage_intel.errors import ModuleDisabledError


_MODULES = (
    cti_bundle_model,
    cti_bundle_inventory,
    cti_bundle_compare,
    cti_bundle_integrity,
    cti_bundle_reporting,
)


# ---------------------------------------------------------------------------
# synthetic fixtures (in memory only; no files, network or execution of input)
# ---------------------------------------------------------------------------

_INDICATOR_ID = "indicator--10000000-0000-4000-8000-000000000001"
_MALWARE_ID = "malware--20000000-0000-4000-8000-000000000002"
_RELATIONSHIP_ID = "relationship--30000000-0000-4000-8000-000000000003"
_DOMAIN_ID = "domain-name--40000000-0000-4000-8000-000000000004"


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
            "id": "indicator--50000000-0000-4000-8000-000000000005",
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
    """Fail immediately on any socket use, restoring the originals on exit."""

    def __enter__(self) -> "_NetworkGuard":
        self._originals = {
            "socket": socket.socket,
            "create_connection": socket.create_connection,
            "getaddrinfo": socket.getaddrinfo,
            "urlopen": urllib.request.urlopen,
        }

        def blocked(*args, **kwargs):
            raise AssertionError("network use is forbidden in CTI integration tests")

        socket.socket = blocked  # type: ignore[assignment]
        socket.create_connection = blocked  # type: ignore[assignment]
        socket.getaddrinfo = blocked  # type: ignore[assignment]
        urllib.request.urlopen = blocked  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        socket.socket = self._originals["socket"]  # type: ignore[assignment]
        socket.create_connection = self._originals["create_connection"]  # type: ignore[assignment]
        socket.getaddrinfo = self._originals["getaddrinfo"]  # type: ignore[assignment]
        urllib.request.urlopen = self._originals["urlopen"]  # type: ignore[assignment]
        return False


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


# ---------------------------------------------------------------------------
# end-to-end composition
# ---------------------------------------------------------------------------


class EndToEndTests(unittest.TestCase):
    def _flow(self) -> None:
        data = _bundle()
        original = copy.deepcopy(data)

        # 1. shared model: one canonical form for every documented input.
        coerced = cti_bundle_model.coerce_bundle(data)
        self.assertEqual(coerced.source, data["source"])
        self.assertEqual(len(coerced.objects), 3)
        self.assertEqual(len(coerced.collections["traffic"]), 1)
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(json.dumps(data)))
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(json.dumps(data).encode("utf-8")))
        self.assertEqual(coerced, cti_bundle_model.coerce_bundle(coerced))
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
        self.assertEqual(inventory["totals"]["objects_in"], 4)
        self.assertEqual(inventory["totals"]["objects_out"], 4)
        self.assertEqual(len(inventory["catalog"]), 4)
        self.assertTrue(all(row["provenance"] for row in inventory["catalog"]))
        self.assertEqual(inventory.as_dict(), cti_bundle_inventory.inventory_cti(_reordered_bundle()).as_dict())
        self.assertEqual(inventory.as_dict(), json.loads(json.dumps(inventory)))

        # 3. classificar: deterministic types with reason codes, never attribution.
        classified = cti_bundle_inventory.classify_cti(data)
        self.assertTrue(classified.valid, classified["issues"])
        self.assertEqual(classified["totals"]["objects"], 4)
        self.assertTrue(classified["classification"])
        self.assertTrue(all(row["reason_codes"] for row in classified["classification"]))
        self.assertEqual(classified.as_dict(), cti_bundle_inventory.classify_cti(_reordered_bundle()).as_dict())

        # 4. indexar: deterministic JSON sidecar, queryable without SQL.
        built = cti_bundle_inventory.index_cti(data)
        self.assertTrue(built.valid, built.issues)
        document = built.value
        self.assertEqual(document["schema"], cti_bundle_inventory.INDEX_SCHEMA)
        self.assertEqual(len(document["objects"]), 4)
        self.assertEqual(
            json.dumps(document, sort_keys=True),
            json.dumps(cti_bundle_inventory.index_cti(_reordered_bundle()).value, sort_keys=True),
        )
        queried = cti_bundle_inventory.query_cti_index(built, type="indicator")
        self.assertTrue(queried.valid, queried.issues)
        self.assertEqual(queried.totals["returned"], 1)
        self.assertEqual([row["object_id"] for row in queried.value], sorted(row["object_id"] for row in queried.value))
        with tempfile.TemporaryDirectory() as tmp:
            written = cti_bundle_inventory.write_cti_index(
                built, str(Path(tmp) / "index.json"), tmp
            )
            self.assertEqual(Path(written.value).name, "index.json")
            self.assertTrue(Path(written.value).is_relative_to(tmp))
            read_back = cti_bundle_inventory.read_cti_index(written.value, tmp)
            self.assertEqual(
                json.dumps(read_back.value, sort_keys=True),
                json.dumps(document, sort_keys=True),
            )

        # 5. comparar: added/removed/changed by declared stable identity.
        comparison = cti_bundle_compare.compare_cti_bundles(data, _changed_bundle())
        self.assertTrue(comparison.valid, comparison.issues)
        self.assertEqual(comparison["summary"]["verdict"], "changed")
        self.assertEqual(comparison.totals["objects_added"], 1)
        self.assertEqual(comparison.totals["objects_changed"], 1)
        self.assertEqual(
            comparison.as_dict(),
            cti_bundle_compare.compare_cti_bundles(_reordered_bundle(), _changed_bundle()).as_dict(),
        )
        same = cti_bundle_compare.compare_cti_bundles(data, _reordered_bundle())
        self.assertEqual(same["summary"]["verdict"], "unchanged")

        # 6. detectar alterações: bounded before/after verdicts.
        changes = cti_bundle_compare.detect_cti_changes(data, _changed_bundle())
        self.assertTrue(changes.valid, changes.issues)
        self.assertEqual(changes["verdicts"]["overall"], "changed")
        self.assertTrue(changes["changes"])

        # 7. correlacionar: direct object links only, with provenance.
        correlation = cti_bundle_compare.correlate_cti_records(data)
        self.assertTrue(correlation.valid, correlation.issues)
        self.assertTrue(correlation["links"])
        self.assertTrue(all(link["provenance"] for link in correlation["links"]))

        # 8. validar: the allowlisted fixture is schema-clean.
        validation = cti_bundle_integrity.validate_cti(data)
        self.assertTrue(validation.valid, validation.issues)
        self.assertEqual(validation.reason_counts, {})
        self.assertEqual(validation.totals["invalid_records"], 0)
        self.assertGreaterEqual(validation.totals["valid_records"], 3)
        self.assertEqual(validation.as_dict(), cti_bundle_integrity.validate_cti(data).as_dict())

        # 9. verificar integridade: hash chain, not a signature.
        seal = cti_bundle_integrity.seal_cti(data)
        self.assertTrue(seal.valid, seal.issues)
        self.assertGreaterEqual(seal.count, 3)
        self.assertTrue(seal.head.startswith("sha256:"))
        verified = cti_bundle_integrity.verify_cti_integrity(data, seal)
        self.assertTrue(verified.valid, verified.issues)
        self.assertIsNone(verified.first_mismatch)
        notes = " ".join(verified.notes)
        self.assertIn("not a digital signature", notes.lower())
        self.assertEqual(
            verified.as_dict(),
            cti_bundle_integrity.verify_cti_integrity(data, seal).as_dict(),
        )

        # 10. explicar: sourced statements with reason codes, no inferred cause.
        explanation = cti_bundle_reporting.explain_cti(data)
        self.assertTrue(explanation["statements"])
        for statement in explanation["statements"]:
            self.assertTrue(statement["reason_codes"])
            self.assertTrue(statement["provenance"])
        self.assertEqual(explanation, cti_bundle_reporting.explain_cti(data))
        self.assertEqual(data, original)  # explanation never mutates input

        # 11. exportar: deterministic, escaped, people-free text formats.
        for fmt in cti_bundle_reporting.FORMATS:
            with self.subTest(format=fmt):
                exported = cti_bundle_reporting.export_cti(data, format=fmt)
                self.assertIsInstance(exported["content"], str)
                self.assertTrue(exported["content"])
                self.assertEqual(exported["content"], cti_bundle_reporting.export_cti(data, format=fmt)["content"])
        self.assertNotIn("author", json.dumps(cti_bundle_reporting.export_cti(data, format="json")))

        # 12. gerar relatório: validated sections and a generated method text.
        report = cti_bundle_reporting.cti_report_sections(data, sections="all")
        self.assertEqual(list(report["order"]), list(cti_bundle_reporting.SECTIONS))
        self.assertEqual(set(report["sections"]), set(cti_bundle_reporting.SECTIONS))
        self.assertIn("No network access", report["method_statement"])
        self.assertIn("no causal relationship", report["method_statement"].lower())
        self.assertEqual(report, cti_bundle_reporting.cti_report_sections(_reordered_bundle(), sections="all"))
        rendered = cti_bundle_reporting.render_cti_report(data, format="json")
        self.assertIsInstance(rendered, str)
        self.assertTrue(rendered.lstrip().startswith("{"))

        # 13. acompanhar: compare supplied snapshots only, no scheduler/network.
        tracked = cti_bundle_reporting.track_cti([data, _changed_bundle()])
        self.assertEqual(tracked["check_count"], 1)
        self.assertTrue(tracked["changes"])
        self.assertEqual(tracked, cti_bundle_reporting.track_cti([data, _changed_bundle()]))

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
        self.assertIn("INVALID_JSON", str(caught.exception))

        # Malformed *records* become issues instead of escaping as exceptions.
        malformed = {"objects": [{"type": 7, "id": 5}, {"type": "indicator"}]}
        reported = cti_bundle_integrity.validate_cti(malformed)
        self.assertFalse(reported.valid)
        self.assertTrue(reported.issues)
        self.assertTrue(any("reason=" in line for line in reported.issues))
        self.assertIsInstance(reported.as_dict()["reason_counts"], dict)

        # Unknown top-level fields never enter the shared model.
        with self.assertRaises(ValidationError) as unknown:
            cti_bundle_model.coerce_bundle({"objects": [], "future_api_field": "value"})
        self.assertIn("UNKNOWN_FIELD", str(unknown.exception))

        # An invalid argument type still fails closed as a TypeError.
        with self.assertRaises(TypeError):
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
        self.assertIn("RELATIONSHIP_CYCLE", reported.reason_counts)

        # Correlation emits direct edges only: a cycle must terminate.
        links = cti_bundle_compare.correlate_cti_records(data)
        self.assertTrue(links.valid, links.issues)
        self.assertTrue(links["links"])
        self.assertEqual(data, original)

    def test_oversized_source_fails_closed(self) -> None:
        huge_text = "x" * (cti_bundle_model.MAX_BYTES + 1)
        with self.assertRaises(CtiLimitError) as caught:
            cti_bundle_model.coerce_bundle(huge_text.encode("utf-8"))
        self.assertEqual(caught.exception.kind, "bytes")
        self.assertEqual(caught.exception.limit, cti_bundle_model.MAX_BYTES)

        too_many = {"objects": [{"type": "x", "id": f"x--{index}"} for index in range(cti_bundle_model.MAX_OBJECTS + 1)]}
        with self.assertRaises(CtiLimitError) as count_caught:
            cti_bundle_model.coerce_bundle(too_many)
        self.assertEqual(count_caught.exception.kind, "objects")
        self.assertEqual(count_caught.exception.limit, cti_bundle_model.MAX_OBJECTS)

    def test_tampered_bundle_fails_closed(self) -> None:
        data = _bundle()
        seal = cti_bundle_integrity.seal_cti(data)
        tampered = copy.deepcopy(data)
        tampered["objects"][0]["confidence"] = 100
        verified = cti_bundle_integrity.verify_cti_integrity(tampered, seal)
        self.assertFalse(verified.valid)
        self.assertIsNotNone(verified.first_mismatch)
        self.assertTrue(any("MISMATCH" in line for line in verified.issues))

    def test_unknown_fields_fail_closed(self) -> None:
        built = cti_bundle_inventory.index_cti(_bundle())
        with self.assertRaises(ValidationError) as query_error:
            cti_bundle_inventory.query_cti_index(built, future_api_field="value")
        self.assertIn("UNKNOWN_QUERY_FIELD", str(query_error.exception))

        with self.assertRaises(ValidationError):
            cti_bundle_reporting.cti_report_sections(_bundle(), sections="all,not-a-section")
        with self.assertRaises(ValidationError):
            cti_bundle_reporting.export_cti(_bundle(), format="xml")
        with self.assertRaises(ValidationError):
            cti_bundle_model.coerce_bundle({"objects": [], "future_api_field": 1})

    def test_api_unknown_fields_fail_closed(self) -> None:
        """Re-check the gates at the HTTP boundary, now that T007 is integrated."""
        registered = _registered_cti_api_handlers()
        if not registered:
            self.skipTest("CTI API routes are not integrated yet; skipping the API-field negative")

        self.assertEqual(
            registered,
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

    def test_socket_guard_fails_on_any_network_use(self) -> None:
        pattern = re.compile(
            r"^\s*(?:import|from)\s+(?:socket|subprocess|urllib|requests|http\.client)\b",
            re.MULTILINE,
        )
        for module in _MODULES:
            text = Path(module.__file__).read_text(encoding="utf-8")
            with self.subTest(module=module.__name__):
                self.assertIsNone(pattern.search(text))
                for forbidden in ("eval(", "exec(", "os.system(", "Popen("):
                    self.assertNotIn(forbidden, text)

        with _NetworkGuard():
            # Canary: prove the guard is armed, so a broken patch cannot turn
            # this into a silent false positive.
            with self.assertRaises(AssertionError):
                socket.socket()
            with self.assertRaises(AssertionError):
                urllib.request.urlopen("http://example.test")

            EndToEndTests("test_end_to_end_flow").test_end_to_end_flow()
            EndToEndTests(
                "test_every_file_write_is_inside_a_temporary_directory"
            ).test_every_file_write_is_inside_a_temporary_directory()


if __name__ == "__main__":
    unittest.main()
