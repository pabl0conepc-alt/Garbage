"""W10 gap-closure regressions for G-0801..G-0817 (W3-17A block).

Audits the five dimensions applied to every ID in ``orchestration/wave-3``:
implementation, per-ID documentation, nominal scenario, offline/stdlib
boundary and verifiable non-goals. All fixtures are synthetic and built in
memory: no sample is executed, unpacked, opened from disk or fetched.

Affected tests::

    python3 -m unittest tests.test_w3_17a tests.test_w3_17b tests.test_w3_17c \
        tests.test_w3_17a_gaps
"""

from __future__ import annotations

import ast
import inspect
import pathlib
import unittest

from garbage_intel import capa_import, malware_triage as mt, static_triage as st
from garbage_intel.modules import fuzzy_hash

from tests.test_w3_17a import PE

ROOT = pathlib.Path(__file__).resolve().parents[1]
IDS = [f"G-{number:04d}" for number in range(801, 818)]
W3_DOC = (ROOT / "docs" / "W3_17A.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_17A.md"
MT_SOURCE = (ROOT / "garbage_intel" / "malware_triage.py").read_text(encoding="utf-8")
ST_SOURCE = (ROOT / "garbage_intel" / "static_triage.py").read_text(encoding="utf-8")

# Public entry points of the W3-17A module and the catalogue idea each one
# implements.  The unified module must carry the same tags.
REQUIRED_IDS = {
    "import_floss_json": ("G-0804",),
    "associate_offsets_with_sections": ("G-0804",),
    "classify_strings": ("G-0805",),
    "detect_packer_markers": ("G-0806",),
    "separate_packer_marker": ("G-0807",),
    "import_malwarebazaar_metadata": ("G-0808",),
    "import_public_sample_metadata": ("G-0809",),
    "fuzzy_distance_report": ("G-0811",),
    "detect_magic_family": ("G-0812",),
    "audit_declared_extensions": ("G-0812",),
    "parse_pe_resources": ("G-0813",),
    "extract_build_metadata": ("G-0814",),
    "analyze_timestamp_anomalies": ("G-0815",),
    "parse_pe_imports": ("G-0816",),
    "classify_sensitive_imports": ("G-0816",),
    "group_apis_by_subsystem": ("G-0817",),
}

# IDs deliberately not reimplemented here; their canonical homes already
# existed before this block.
SKIPPED_HOMES = {
    "G-0801": (capa_import, "import_capa_json"),
    "G-0802": (capa_import, "capability_evidence"),
    "G-0803": (capa_import, "compare_capa"),
    "G-0810": (fuzzy_hash, "similarity_digests"),
}

ALLOWED_IMPORTS = {
    "__future__", "hashlib", "json", "re", "struct", "datetime", "typing",
    "errors", "modules",  # sibling, read-only helpers
}
FORBIDDEN_CALLS = {
    "open", "exec", "eval", "compile", "system", "popen", "Popen", "run",
    "check_output", "urlopen", "connect", "__import__",
}
FORBIDDEN_FLAGS = {
    "is_confirmation", "network_access", "downloaded", "decode_attempted",
    "sample_executed", "creation_date_inferred", "xml_loaded", "confirmed",
}


def _capa_report(rule: str = "synthetic/rule") -> dict:
    return {
        "capabilities": {
            rule: {
                "meta": {"namespace": "test"},
                "evidence": [{"address": "0x1000", "description": "declared"}],
                "confidence": "low",
            }
        }
    }


def _results():
    """One deterministic synthetic result per implemented entry point."""
    imported = mt.import_floss_json({"strings": [{"value": "text", "offset": 4}]})
    parsed = mt.parse_pe_imports(PE)
    tlsh = "T1E143029E878CCCD02DDB0B2488B3F246EBFC7966754E8B9B26BDC9594F064F75424602"
    return [
        imported,
        mt.associate_offsets_with_sections(imported, [{"name": ".rdata", "start": 0, "end": 16}]),
        mt.classify_strings(["plain", "4142434445464748"]),
        mt.detect_packer_markers(b"UPX0"),
        mt.separate_packer_marker({"name": "UPX", "marker": "UPX0"}),
        mt.import_malwarebazaar_metadata({"reference": "operator-note"}),
        mt.import_public_sample_metadata({"reference": "operator-note"}),
        mt.fuzzy_distance_report(tlsh, tlsh),
        mt.detect_magic_family(b"MZ"),
        mt.audit_declared_extensions([{"name": "a.exe", "data": b"MZ"}]),
        mt.parse_pe_resources(PE),
        mt.extract_build_metadata(PE),
        mt.analyze_timestamp_anomalies([0], as_of=1700000000),
        parsed,
        mt.classify_sensitive_imports(parsed),
        mt.group_apis_by_subsystem(parsed),
    ]


def _walk_flags(node, report, path="result"):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in FORBIDDEN_FLAGS and value not in (False, None):
                report.append(f"{path}.{key}={value!r}")
            if key == "intent" and value not in (None, "not_inferred"):
                report.append(f"{path}.{key}={value!r}")
            _walk_flags(value, report, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _walk_flags(value, report, f"{path}[{index}]")


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_documented_in_both_documents(self):
        self.assertTrue(AUDIT_DOC.is_file())
        audit = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)
                self.assertIn(identifier, audit)

    def test_public_docstrings_cite_their_ids_in_both_modules(self):
        for module in (mt, st):
            for name, expected in REQUIRED_IDS.items():
                doc = inspect.getdoc(getattr(module, name)) or ""
                for identifier in expected:
                    with self.subTest(module=module.__name__, name=name, identifier=identifier):
                        self.assertIn(identifier, doc)

    def test_skipped_ids_keep_their_canonical_home_and_are_not_duplicated(self):
        for identifier, (module, function) in SKIPPED_HOMES.items():
            with self.subTest(identifier=identifier):
                self.assertTrue(hasattr(module, function))
                self.assertNotIn(f"def {function}(", MT_SOURCE)
                self.assertNotIn(f"def {function}(", ST_SOURCE)


class OfflineBoundaryTests(unittest.TestCase):
    def test_module_imports_only_stdlib_and_read_only_siblings(self):
        tree = ast.parse(MT_SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        self.assertLessEqual(imported, ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS)

    def test_no_file_network_or_process_calls(self):
        tree = ast.parse(MT_SOURCE)
        used = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertFalse(used & FORBIDDEN_CALLS, used & FORBIDDEN_CALLS)

    def test_non_goal_flags_are_never_asserted_true(self):
        violations: list[str] = []
        for result in _results():
            _walk_flags(result, violations)
        self.assertEqual(violations, [])

    def test_unified_module_keeps_the_same_g080x_behaviour(self):
        args = [
            ([{"dll": "KERNEL32.DLL", "functions": [{"name": "RegSetValueExW"}]}],),
            ([{"dll": "CUSTOM.DLL", "functions": [{"name": "CreateFileW"}]}],),
            ({"strings": [{"value": "a", "offset": 4}, {"value": "b"}]},),
        ]
        for pair in ((mt.classify_sensitive_imports, st.classify_sensitive_imports),
                     (mt.group_apis_by_subsystem, st.group_apis_by_subsystem),
                     (mt.import_floss_json, st.import_floss_json)):
            for values in args:
                with self.subTest(function=pair[0].__name__, values=values[:1]):
                    self.assertEqual(pair[0](*values), pair[1](*values))


class NominalScenarioTests(unittest.TestCase):
    def test_g0801_imports_capa_report(self):
        result = capa_import.import_capa_json(_capa_report())
        self.assertEqual(result["total"], 1)
        self.assertFalse(result["capabilities"][0]["rule"].startswith("capability-"))

    def test_g0802_renders_evidence_as_a_lead(self):
        capability = capa_import.import_capa_json(_capa_report())["capabilities"][0]
        result = capa_import.capability_evidence(capability)
        self.assertEqual(result["evidence"][0]["address"], "0x1000")
        self.assertFalse(result["is_confirmation"])

    def test_g0803_compares_two_capa_versions(self):
        old = _capa_report("synthetic/old")
        new = _capa_report("synthetic/new")
        result = capa_import.compare_capa(old, new)
        self.assertEqual(result["counts"]["added"], 1)
        self.assertEqual(result["counts"]["removed"], 1)

    def test_g0804_links_declared_offsets_without_inventing_any(self):
        report = mt.import_floss_json({"strings": [{"value": "txt", "offset": "0x10"}]})
        linked = mt.associate_offsets_with_sections(
            report, [{"name": ".rdata", "start": 0, "end": 32}]
        )
        self.assertEqual(linked["strings"][0]["sections"], [".rdata"])
        self.assertEqual(mt.import_floss_json([{"value": "txt"}])["strings"][0]["offsets"], [])

    def test_g0805_classifies_text_without_decoding(self):
        result = mt.classify_strings(["abc", "4142434445464748"])
        self.assertEqual(result["groups"]["ascii"], ["abc"])
        self.assertEqual(result["groups"]["hex"], ["4142434445464748"])
        self.assertFalse(result["decode_attempted"])

    def test_g0806_finds_signatures_only(self):
        result = mt.detect_packer_markers(b"UPX0")
        self.assertEqual(result["markers"][0]["name"], "UPX")
        self.assertEqual(result["checked_signatures"], 13)

    def test_g0807_separates_marker_from_intent(self):
        result = mt.separate_packer_marker({"name": "UPX", "marker": "UPX0"})
        self.assertIsNone(result["intent"])
        self.assertEqual(result["intent_inference"], "not_inferred")

    def test_g0808_requires_reference_and_stays_offline(self):
        result = mt.import_malwarebazaar_metadata({"reference": "note", "sha256": "a" * 64})
        self.assertEqual(result["entries"][0]["hashes"]["sha256"], "a" * 64)
        self.assertFalse(result["entries"][0]["network_access"])

    def test_g0809_transcribes_public_metadata_without_fetching(self):
        result = mt.import_public_sample_metadata([{"reference": "note", "source": "public"}])
        self.assertEqual(result["entries"][0]["source"], "public")
        self.assertFalse(result["downloaded"])

    def test_g0810_reuses_existing_digest_algorithms(self):
        digests = fuzzy_hash.similarity_digests(b"alpha beta gamma delta")
        report = mt.fuzzy_distance_report(digests, digests)
        self.assertEqual(report["parameters"]["engine"], "garbage_intel.modules.fuzzy_hash")
        self.assertFalse(report["parameters"]["sample_executed"])

    def test_g0811_shows_distances_limits_and_errors(self):
        tlsh = "T1E143029E878CCCD02DDB0B2488B3F246EBFC7966754E8B9B26BDC9594F064F75424602"
        report = mt.fuzzy_distance_report(tlsh, tlsh)
        self.assertEqual(report["tlsh"]["value"], 0)
        self.assertTrue(report["close"]["tlsh"])
        self.assertIn("error", mt.fuzzy_distance_report("bad", "bad")["tlsh"])

    def test_g0812_detects_magic_and_flags_disguise(self):
        result = mt.audit_declared_extensions([{"name": "a.exe", "data": b"%PDF-1.7"}])
        self.assertTrue(result["items"][0]["mismatch"])
        self.assertEqual(mt.detect_magic_family(b"MZ")["families"], ["pe"])

    def test_g0813_reads_resources_without_loading_manifest_xml(self):
        result = mt.parse_pe_resources(PE)
        self.assertEqual(result["version_info"]["file_version"], "1.2.3.4")
        self.assertFalse(result["manifests"][0]["xml_loaded"])

    def test_g0814_never_infers_creation_date(self):
        result = mt.extract_build_metadata(PE)
        self.assertEqual(result["timestamp"]["raw"], 1600000000)
        self.assertFalse(result["creation_date_inferred"])

    def test_g0815_explains_anomalies_without_accusation(self):
        result = mt.analyze_timestamp_anomalies([0], as_of=1700000000)
        kinds = {item["kind"] for item in result["items"][0]["anomalies"]}
        self.assertIn("zero_timestamp", kinds)
        self.assertTrue(all(item["explanation"] for item in result["items"][0]["anomalies"]))
        self.assertFalse(result["is_confirmation"])

    def test_g0816_classifies_imported_apis_as_indicators(self):
        result = mt.classify_sensitive_imports(mt.parse_pe_imports(PE))
        self.assertEqual(result["groups"]["registry"], ["RegOpenKeyExW"])
        self.assertTrue(all(match["is_indicator_only"] for match in result["matches"]))

    def test_g0817_groups_known_dlls_and_leaves_unknowns_ungrouped(self):
        result = mt.group_apis_by_subsystem(mt.parse_pe_imports(PE))
        self.assertEqual(result["subsystems"]["base_system"]["dlls"], ["KERNEL32.DLL"])
        other = mt.group_apis_by_subsystem(
            [{"dll": "UNKNOWN.DLL", "functions": [{"name": "CreateFileW"}]}]
        )
        self.assertEqual(other["ungrouped"][0]["reason"], "dll_sem_subsistema_documentado")


class RegressionTests(unittest.TestCase):
    def test_g0804_truncation_is_reported_as_a_warning(self):
        report = mt.import_floss_json(
            {"strings": [{"value": f"s{index}"} for index in range(600)]}
        )
        self.assertEqual(report["total"], 500)
        self.assertIn("truncadas", " ".join(report["warnings"]))
        unified = st.import_floss_json(
            {"strings": [{"value": f"s{index}"} for index in range(600)]}
        )
        self.assertEqual(unified["warnings"], report["warnings"])

    def test_g0816_api_in_two_categories_appears_in_both(self):
        imports = [{"dll": "advapi32.dll", "functions": [{"name": "RegSetValueExW"}]}]
        for module in (mt, st):
            with self.subTest(module=module.__name__):
                result = module.classify_sensitive_imports(imports)
                self.assertEqual(result["groups"]["registry"], ["RegSetValueExW"])
                self.assertEqual(result["groups"]["persistence"], ["RegSetValueExW"])
                self.assertEqual(result["matches"][0]["categories"], ["registry", "persistence"])

    def test_g0817_all_documented_functionalities_are_exposed(self):
        imports = [{"dll": "advapi32.dll", "functions": [{"name": "RegSetValueExW"}]}]
        result = mt.group_apis_by_subsystem(imports)
        self.assertEqual(
            result["subsystems"]["security_and_registry"]["declared_functionalities"],
            ["persistence", "registry"],
        )
        unknown = mt.group_apis_by_subsystem(
            [{"dll": "UNKNOWN.DLL", "functions": [{"name": "RegSetValueExW"}]}]
        )
        self.assertEqual(
            unknown["ungrouped"][0]["declared_functionalities"], ["registry", "persistence"]
        )

    def test_g0812_pe_magic_is_decodable_and_detected(self):
        for module in (mt, st):
            with self.subTest(module=module.__name__):
                for signature in module.MAGIC_SIGNATURES:
                    bytes.fromhex(signature["pattern"])
                self.assertEqual(module.detect_magic_family(b"MZ\x90\x00")["families"], ["pe"])
                disguised = module.audit_declared_extensions(
                    [{"name": "invoice.pdf", "data": b"MZ\x90\x00"}]
                )
                self.assertTrue(disguised["items"][0]["mismatch"])
                self.assertFalse(disguised["items"][0]["is_confirmation"])

    def test_all_ids_have_a_nominal_test(self):
        names = {
            name.removeprefix("test_")
            for name in dir(NominalScenarioTests) if name.startswith("test_g")
        }
        for identifier in IDS:
            suffix = identifier.lower().replace("-", "")
            with self.subTest(identifier=identifier):
                self.assertTrue(
                    any(name.startswith(suffix) for name in names),
                    f"no nominal scenario for {identifier}",
                )


if __name__ == "__main__":
    unittest.main()
