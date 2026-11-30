"""W6-FIX-07: nomes públicos desambiguados e lacunas de teste da Onda 3.

Cobre (a) as colisões de nomes ainda abertas da Auditoria 09 (Advisory,
Dependency, HuntEvent, Statement; Component/ComponentChange já resolutionadas
pela unificação wave-3), (b) funções de ``__all__`` sem teste nominal e
(c) os ``assertRaises`` ausentes em ``macos_forensics_extra`` e
``container_formats/*``. Somente stdlib, sem rede e sem gravação fora de
diretórios temporários.
"""

from __future__ import annotations

import dataclasses
import struct
import tempfile
import unittest
from pathlib import Path

import garbage_intel.acquisition_ops as acquisition_ops
import garbage_intel.detection_lifecycle as detection_lifecycle
import garbage_intel.fs_structures as fs_structures
import garbage_intel.hunt_timeline as hunt_timeline
import garbage_intel.hunt_workbench as hunt_workbench
import garbage_intel.incident_ops as incident_ops
import garbage_intel.ir_dossier as ir_dossier
import garbage_intel.macos_forensics_extra as macos_extra
import garbage_intel.resilience_checks as resilience_checks
import garbage_intel.sbom as sbom
import garbage_intel.supply_chain as supply_chain
import garbage_intel.unix_artifacts_ext as unix_artifacts_ext
import garbage_intel.vuln_context as vuln_context
import garbage_intel.vuln_lifecycle as vuln_lifecycle
import garbage_intel.windows_forensics as windows_forensics
from garbage_intel.container_formats import _common as container_common
from garbage_intel.container_formats.columnar import _CompactReader, _FormatError
from garbage_intel.container_formats.columnar import analyse_arrow_ipc, analyse_parquet
from garbage_intel.container_formats.geo_cad import analyse_geopackage, analyse_shapefiles
from garbage_intel.container_formats.mailboxes import analyse_maildir
from garbage_intel.errors import ValidationError


class PublicNameCollisionTests(unittest.TestCase):
    """Cada modelo com semântica distinta tem um nome público distinto."""

    RENAMES = (
        (vuln_context, "Advisory", "ProductAdvisory"),
        (vuln_lifecycle, "Advisory", "NormalizedAdvisory"),
        (supply_chain, "Dependency", "SbomDependency"),
        (ir_dossier, "Dependency", "OperationalDependency"),
        (incident_ops, "Dependency", "ServiceDependency"),
        (hunt_timeline, "HuntEvent", "TimelineEvent"),
        (hunt_workbench, "HuntEvent", "WorkbenchEvent"),
        (ir_dossier, "Statement", "DossierStatement"),
        (incident_ops, "Statement", "ApprovedStatement"),
    )

    def test_old_ambiguous_names_are_gone_and_new_names_are_exported(self):
        for module, old, new in self.RENAMES:
            with self.subTest(module=module.__name__, name=new):
                self.assertTrue(hasattr(module, new))
                self.assertIn(new, module.__all__)
                self.assertFalse(
                    hasattr(module, old),
                    f"{module.__name__} ainda expõe o nome ambíguo {old}",
                )

    def test_models_keep_distinct_field_sets(self):
        groups = (
            (vuln_context.ProductAdvisory, vuln_lifecycle.NormalizedAdvisory),
            (supply_chain.SbomDependency, ir_dossier.OperationalDependency,
             incident_ops.ServiceDependency),
            (hunt_timeline.TimelineEvent, hunt_workbench.WorkbenchEvent),
            (ir_dossier.DossierStatement, incident_ops.ApprovedStatement),
        )
        for models in groups:
            with self.subTest(models=[item.__name__ for item in models]):
                schemas = [
                    frozenset(item.__dataclass_fields__) for item in models
                ]
                self.assertEqual(len(schemas), len(set(schemas)))
                for model in models:
                    self.assertTrue(dataclasses.is_dataclass(model))

    def test_component_family_has_no_cross_module_collision(self):
        # A unificação wave-3 preservou ComponentChange (14a) e renomeou a
        # variante 14b; Component permanece definido apenas em sbom.py.
        self.assertIs(supply_chain.Component, sbom.Component)
        self.assertTrue(hasattr(supply_chain, "ComponentChange"))
        self.assertTrue(hasattr(supply_chain, "ComponentChange__w3_14b"))
        self.assertIsNot(supply_chain.ComponentChange, supply_chain.ComponentChange__w3_14b)


class OrphanApiTests(unittest.TestCase):
    """Testes nominais para funções de ``__all__`` sem chamador nos testes W3."""

    def test_acquisition_ops_helpers(self):
        self.assertEqual(acquisition_ops.human_bytes(2048), "2.0 KiB")
        sample = acquisition_ops.ThroughputSample(100, 1)
        self.assertEqual(acquisition_ops.measured_rate([sample]), 100.0)

    def test_detection_lifecycle_orphans(self):
        doc = detection_lifecycle.render_false_positive_doc(
            "R-1", [{"context": "a|b", "reason": "motivo"}]
        )
        self.assertIn("# Falsos positivos esperados — R-1", doc)
        self.assertIn("a\\|b", doc)
        exported = detection_lifecycle.export_package__w3_18b(
            {"rules": [{"id": "R1", "title": "regra"}]}
        )
        self.assertEqual(exported["written"], [])
        self.assertEqual(exported["export"]["rules"][0]["id"], "R1")
        self.assertEqual(
            set(exported["export"]["files"]),
            {"manifest.json", "rules.json", "tests.json"},
        )

    def test_fs_structures_detect_filesystem(self):
        image = bytearray(70_000)
        image[32:36] = b"NXSB"
        found = fs_structures.detect_filesystem(bytes(image))
        self.assertEqual(found["primary"], "apfs")
        self.assertIn(32, [item["offset"] for item in found["candidates"]])

    def test_hunt_timeline_orphans(self):
        raw = {
            "event_id": "e1", "source": "s",
            "timestamp": "2026-01-01T00:00:00Z",
        }
        converted = hunt_timeline.coerce_events([raw])
        self.assertEqual(len(converted), 1)
        self.assertIsInstance(converted[0], hunt_timeline.TimelineEvent)
        info = hunt_timeline.parse_event(raw)
        self.assertEqual(info.precision, "second")
        self.assertTrue(info.utc.endswith("Z"))

    def test_hunt_workbench_make_query_version(self):
        version = hunt_workbench.make_query_version("q", "SELECT 1", 1)
        self.assertEqual((version.query_id, version.version), ("q", 1))
        self.assertEqual(version.statement, "SELECT 1")
        self.assertEqual(len(version.digest), 64)

    def test_supply_chain_orphans(self):
        document = supply_chain.as_sbom_document({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "version": 1, "components": [],
        })
        self.assertEqual(document.format, "CycloneDX")
        component = sbom.Component("a", "1", "pkg:npm/a@1", (), (), "")
        self.assertEqual(supply_chain.component_label(component), "a@1")

    def test_unix_artifacts_ext_orphans(self):
        cmdline = unix_artifacts_ext.parse_kernel_cmdline("quiet console=ttyS0")
        self.assertEqual(cmdline.items[0], {"key": "quiet", "value": None, "flag": True})
        sudoers = unix_artifacts_ext.parse_sudoers_text(
            "Defaults env_reset\n%adm ALL=(ALL) ALL"
        )
        self.assertEqual(sudoers.summary["rules"], 1)
        diff = unix_artifacts_ext.compare_snapshot_items(
            [{"name": "a", "v": 1}], [{"name": "a", "v": 2}], keys=("name",)
        )
        self.assertEqual(diff.items[0]["status"], "changed")

    def test_windows_forensics_parse_custom_destinations(self):
        payload = struct.pack("<II", 1, 1) + b"\x00" * 16
        parsed = windows_forensics.parse_custom_destinations(payload)
        self.assertEqual(parsed["format"], "custom_destinations")
        self.assertEqual(parsed["kind"], "custom")

    def test_vuln_lifecycle_reachability_wrapper(self):
        document = {
            "components": [{"bom-ref": "a", "name": "a"}],
            "dependencies": [{"ref": "a", "dependsOn": []}],
        }
        findings = [{"component": "a", "cve": "CVE-2024-0001", "severity": "high"}]
        reachable = vuln_lifecycle.reachable_vulnerabilities(document, findings)
        self.assertEqual([item.component for item in reachable], ["a"])

    def test_vuln_lifecycle_importers_are_nominally_called(self):
        cases = (
            (vuln_lifecycle.import_npm_dependencies,
             {"dependencies": {"a": {"version": "1.0"}}}, "npm", "a"),
            (vuln_lifecycle.import_pypi_dependencies,
             [{"name": "a", "version": "1.0"}], "pypi", "a"),
            (vuln_lifecycle.import_maven_dependencies,
             "[INFO] +- org.example:lib:jar:1.2.3:compile\n", "maven",
             "org.example:lib"),
            (vuln_lifecycle.import_go_dependencies,
             "module x\n\nrequire a/b v1.0.0\n", "go", "a/b"),
            (vuln_lifecycle.import_cargo_dependencies,
             '[[package]]\nname = "a"\nversion = "1.0"\n', "cargo", "a"),
            (vuln_lifecycle.import_gem_dependencies,
             "GEM\n  specs:\n    rack (2.2.0)\n", "gem", "rack"),
            (vuln_lifecycle.import_nuget_dependencies,
             {"dependencies": {"net8.0": {
                 "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"},
             }}}, "nuget", "Newtonsoft.Json"),
        )
        for importer, data, ecosystem, name in cases:
            with self.subTest(importer=importer.__name__):
                records = importer(data)
                self.assertTrue(records)
                self.assertEqual(records[0].ecosystem, ecosystem)
                self.assertEqual(records[0].name, name)

    def test_resilience_checks_parser_deadline(self):
        deadline = resilience_checks.parser_deadline("archive")
        self.assertEqual(deadline.seconds, resilience_checks.timeout_for("archive"))
        overridden = resilience_checks.parser_deadline(
            "archive", overrides={"archive": 2}
        )
        self.assertEqual(overridden.seconds, 2.0)


class MacosForensicsErrorTests(unittest.TestCase):
    """G-0204..G-0225: entradas malformadas são recusadas localmente."""

    def test_invalid_plist_is_rejected(self):
        with self.assertRaises(ValueError):
            macos_extra.parse_plist_document(b"not a plist")

    def test_wrong_source_type_is_rejected(self):
        with self.assertRaises(TypeError):
            macos_extra.parse_plist_document(123)

    def test_missing_spotlight_store_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                macos_extra.inspect_spotlight_store(Path(folder) / "missing.sqlite")

    def test_non_sqlite_spotlight_store_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "store.sqlite"
            target.write_bytes(b"not a database")
            with self.assertRaises(ValueError):
                macos_extra.inspect_spotlight_store(target)

    def test_missing_attribute_store_and_launch_items_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                macos_extra.extract_spotlight_attributes(Path(folder) / "missing")
            with self.assertRaises(FileNotFoundError):
                macos_extra.read_launch_items(Path(folder) / "missing")


class ContainerFormatErrorTests(unittest.TestCase):
    """G-0376..G-0400: erros de parsing binário e de limites são exercitados."""

    def test_columnar_rejects_non_bytes(self):
        with self.assertRaises(ValidationError):
            analyse_parquet("not bytes")
        with self.assertRaises(ValidationError):
            analyse_arrow_ipc("not bytes")

    def test_compact_reader_rejects_truncated_input(self):
        with self.assertRaises(_FormatError):
            _CompactReader(b"")._varint()

    def test_xml_with_doctype_is_refused_before_parsing(self):
        with self.assertRaises(ValidationError):
            container_common.safe_xml(b"<!DOCTYPE foo><foo/>")

    def test_bytes_helper_rejects_wrong_type(self):
        with self.assertRaises(ValidationError):
            container_common.as_bytes(123)

    def test_geopackage_requires_regular_file(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValidationError):
                analyse_geopackage(Path(folder) / "missing.gpkg")

    def test_shapefiles_refuse_symlinks(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "real"
            target.write_bytes(b"")
            link = Path(folder) / "layer.shp"
            link.symlink_to(target)
            with self.assertRaises(ValidationError):
                analyse_shapefiles(link)

    def test_maildir_requires_existing_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValidationError):
                analyse_maildir(Path(folder) / "missing")


if __name__ == "__main__":
    unittest.main()
