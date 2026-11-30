"""W10 gap closure for the W3-14B block (G-0676..G-0700).

Audits the four dimensions applied to every ID in the catalogue block:
implementation present, public API docstrings cite the ID, a nominal scenario
exists, and the module stays offline/stdlib-only with its non-goals intact.
Affected tests::

    python3 -m unittest tests.test_w3_14b tests.test_w10_gap_14b
"""

from __future__ import annotations

import ast
import inspect
import tempfile
import unittest
from pathlib import Path

from garbage_intel import supply_chain as sc
from garbage_intel.errors import ValidationError
from garbage_intel.sbom import Component
from tests.test_w3_14b import WORKFLOW

MODULE_PATH = "garbage_intel/supply_chain.py"

# Imports that would break the "offline, operator-provided data only" promise.
# ``pathlib`` and ``urllib.parse`` are allowed: they only read a directory the
# caller chose and parse a URL the caller supplied; neither opens a socket.
FORBIDDEN_IMPORTS = {
    "socket", "http", "httpx", "requests", "subprocess", "multiprocessing",
    "urllib.request", "asyncio", "ftplib", "smtplib", "telnetlib",
}

# Every public callable of this block must name the catalogue idea it
# implements. Data classes are part of the public API (all are in __all__).
REQUIRED_IDS = {
    # G-0676..G-0679
    "catalog_ci_workflows": ("G-0676",),
    "WorkflowFile": ("G-0676",),
    "WorkflowRevision": ("G-0676",),
    "WorkflowRepo": ("G-0676",),
    "WorkflowCatalog": ("G-0676",),
    "analyze_workflow_permissions": ("G-0677",),
    "PermissionEntry": ("G-0677",),
    "PermissionReport": ("G-0677",),
    "list_action_refs": ("G-0678",),
    "find_mutable_action_refs": ("G-0678",),
    "ActionRef": ("G-0678",),
    "compare_pinned_action_sha": ("G-0679",),
    "ShaComparison": ("G-0679",),
    # G-0680..G-0684
    "import_dependency_manifests": ("G-0680",),
    "SbomDependency": ("G-0680",),
    "ManifestFile": ("G-0680",),
    "ManifestImport": ("G-0680",),
    "diff_lockfiles": ("G-0681",),
    "DependencyChange": ("G-0681",),
    "LockfileDiff": ("G-0681",),
    "find_git_dependencies_without_immutable_ref": ("G-0682",),
    "GitDependencyFinding": ("G-0682",),
    "inventory_package_registries": ("G-0683",),
    "RegistryEntry": ("G-0683",),
    "RegistryInventory": ("G-0683",),
    "find_undocumented_private_registries": ("G-0684",),
    "RegistryFinding": ("G-0684",),
    # G-0685..G-0689
    "compare_package_metadata": ("G-0685",),
    "MetadataDifference": ("G-0685",),
    "MetadataComparison": ("G-0685",),
    "recognize_license_notices": ("G-0686",),
    "LicenseNotice": ("G-0686",),
    "scan_source_sbom": ("G-0687",),
    "component_origin": ("G-0688",),
    "annotate_component_origins": ("G-0688",),
    "report_components_without_verifiable_origin": ("G-0689",),
    "OriginFinding": ("G-0689",),
    "OriginReport": ("G-0689",),
    # G-0690..G-0694
    "import_hardware_inventory": ("G-0690",),
    "import_service_inventory": ("G-0691",),
    "BomComponent": ("G-0690", "G-0691"),
    "BomDocument": ("G-0690", "G-0691"),
    "catalog_crypto_bom": ("G-0692",),
    "CryptoAsset": ("G-0692",),
    "CryptoCatalog": ("G-0692",),
    "import_ml_bom": ("G-0693",),
    "MlModel": ("G-0693",),
    "MlDataset": ("G-0693",),
    "MlBom": ("G-0693",),
    "compare_boms": ("G-0694",),
    "ComponentChange__w3_14b": ("G-0694",),
    "BomComparison": ("G-0694",),
    # G-0695..G-0700
    "check_signature_policy": ("G-0695",),
    "SignatureCheck": ("G-0695",),
    "SignaturePolicyReport": ("G-0695",),
    "assess_provenance_transparency": ("G-0696",),
    "TransparencyAssessment": ("G-0696",),
    "filter_sbom_by_scope": ("G-0697",),
    "build_component_index": ("G-0698",),
    "IndexEntry": ("G-0698",),
    "ComponentIndex": ("G-0698",),
    "sbom_diff_text": ("G-0699",),
    "SbomTextDiff": ("G-0699",),
    "schema_fixtures": ("G-0700",),
}

BLOCK_FUNCTIONS = tuple(
    name for name, ids in REQUIRED_IDS.items()
    if callable(getattr(sc, name, None)) and not inspect.isclass(getattr(sc, name, None))
)


def _component(name: str, version: str, purl: str = "", **extra):
    return Component(name, version, purl, (), (), "", dict(extra))


class GapClosureMetaTests(unittest.TestCase):
    """Regression tests for the four audit dimensions (not for behaviour)."""

    def test_public_api_docstrings_cite_their_ids(self):
        """No public callable of the block may lose its G-xxxx tag."""
        for name, expected in REQUIRED_IDS.items():
            doc = inspect.getdoc(getattr(sc, name)) or ""
            for gap_id in expected:
                self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")

    def test_module_is_offline_stdlib_only(self):
        tree = ast.parse(Path(MODULE_PATH).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & FORBIDDEN_IMPORTS, imported & FORBIDDEN_IMPORTS)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"open", "exec", "eval", "__import__"})

    def test_no_duplicate_supply_chain_module(self):
        """Each block function has exactly one definition in the package."""
        definitions: dict[str, list[str]] = {name: [] for name in BLOCK_FUNCTIONS}
        for path in Path("garbage_intel").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in definitions:
                    definitions[node.name].append(path.name)
        for name, paths in definitions.items():
            self.assertEqual(paths, ["supply_chain.py"], f"{name}: {paths}")

    def test_module_is_the_single_owner_of_the_block(self):
        """Merge unification kept one module; no shadow copy was introduced."""
        names = sorted(p.name for p in Path("garbage_intel").glob("*supply*"))
        self.assertEqual(names, ["supply_chain.py"])
        self.assertEqual(len(sc.__all__), len(set(sc.__all__)))

    def test_non_goals_are_declared_in_the_api(self):
        self.assertIn("não afirma segurança", sc.TRANSPARENCY_CLAIM)
        self.assertIn("não verifica criptograficamente",
                      inspect.getdoc(sc.check_signature_policy))
        self.assertIn("sem executar código", inspect.getdoc(sc.scan_source_sbom))
        self.assertIn("não são arquivos oficiais baixados da rede",
                      " ".join(inspect.getdoc(sc.schema_fixtures).lower().split()))
        self.assertTrue({"registry.npmjs.org", "pypi.org"} <= sc.KNOWN_PUBLIC_REGISTRIES)


class GapClosureNominalTests(unittest.TestCase):
    """One successful scenario per ID, proving the implementation is present."""

    def test_g0676_catalog(self):
        catalog = sc.catalog_ci_workflows({"acme/api": {"main": {"ci.yml": WORKFLOW}}})
        self.assertEqual(catalog.repositories[0].name, "acme/api")
        self.assertEqual(catalog.repositories[0].revisions[0].workflows[0].jobs, ("build",))

    def test_g0677_permissions(self):
        report = sc.analyze_workflow_permissions(WORKFLOW)
        self.assertEqual(report.write_scopes, ("build:contents",))
        self.assertEqual(report.summary["write"], 1)

    def test_g0678_action_refs(self):
        refs = sc.list_action_refs(WORKFLOW)
        self.assertEqual({item.kind for item in refs}, {"mutable", "pinned", "local"})
        self.assertEqual([item.action for item in sc.find_mutable_action_refs(WORKFLOW)],
                         ["actions/checkout"])

    def test_g0679_sha_compare(self):
        sha = "a" * 40
        self.assertTrue(sc.compare_pinned_action_sha("a/b", sha.upper(), sha).match)
        self.assertEqual(sc.compare_pinned_action_sha("a/b", sha, "b" * 40).reason, "mismatch")

    def test_g0680_manifests(self):
        result = sc.import_dependency_manifests(
            {"package.json": '{"dependencies":{"left-pad":"^1.3.0"}}'})
        self.assertEqual(result.dependencies[0].version, "1.3.0")
        self.assertEqual(result.files[0].format, "npm")

    def test_g0681_lockfile_diff(self):
        diff = sc.diff_lockfiles("foo==1.0\n", "foo==1.1\n")
        self.assertEqual((diff.updated[0].before, diff.updated[0].after), ("1.0", "1.1"))

    def test_g0682_git_ref(self):
        dep = sc.SbomDependency("d", "1", "npm", "", "", "git+https://example.org/d.git#main")
        findings = sc.find_git_dependencies_without_immutable_ref([dep])
        self.assertEqual([item.name for item in findings], ["d"])

    def test_g0683_registry_inventory(self):
        dep = sc.SbomDependency("a", "1", "npm", "", "", "pkg:npm/a@1")
        entries = sc.inventory_package_registries([dep]).entries
        self.assertEqual(entries[0].host, "registry.npmjs.org")
        self.assertTrue(entries[0].known)

    def test_g0684_private_registry(self):
        dep = sc.SbomDependency("p", "1", "npm", "", "", "https://registry.internal.corp/p")
        self.assertEqual(len(sc.find_undocumented_private_registries([dep])), 1)
        self.assertEqual(sc.find_undocumented_private_registries(
            [dep], ["*.internal.corp"]), ())

    def test_g0685_metadata(self):
        result = sc.compare_package_metadata({"name": "demo"}, {"name": "other"})
        self.assertEqual(result.differences[0].status, "mismatch")
        self.assertTrue(result.differences[0].risky)

    def test_g0686_license_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            notices = sc.recognize_license_notices(directory)
            self.assertEqual(notices[0].spdx_ids, ("MIT",))
            self.assertEqual(len(notices[0].sha256), 64)

    def test_g0687_static_source_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "app.py").write_text(
                "import requests\nraise RuntimeError('never executed')\n", encoding="utf-8")
            document = sc.scan_source_sbom(directory, project_name="demo")
            self.assertEqual([item.name for item in document.components], ["requests"])
            self.assertEqual(document.components[0].extra["origin"], "inferred")

    def test_g0688_origins(self):
        components = (_component("a", "1"), _component("b", "1"))
        marked = sc.annotate_component_origins(components, inferred=["a"])
        self.assertEqual([sc.component_origin(item) for item in marked],
                         ["inferred", "unknown"])
        self.assertEqual(components[0].extra, {})

    def test_g0689_unverifiable_origin(self):
        report = sc.report_components_without_verifiable_origin(
            (_component("a", "1", origin="inferred"), _component("b", "1", "pkg:generic/b@1", origin="declared")))
        self.assertEqual([item.name for item in report.findings], ["a"])
        self.assertEqual(report.verifiable_count, 1)

    def test_g0690_hbom(self):
        document = sc.import_hardware_inventory(
            {"assets": [{"name": "srv-1", "serial": "SN-1", "firmware": "2.1"}]})
        self.assertEqual(document.kind, "HBOM")
        self.assertEqual(document.components[0].identifiers["serial"], "SN-1")

    def test_g0691_saasbom(self):
        document = sc.import_service_inventory(
            {"services": [{"name": "mail", "vendor": "Example", "plan": "pro"}]})
        self.assertEqual(document.kind, "SaaSBOM")
        self.assertEqual(document.components[0].version, "pro")

    def test_g0692_crypto_bom(self):
        catalog = sc.catalog_crypto_bom({"components": [
            {"name": "AES", "type": "algorithm",
             "cryptoProperties": {"assetType": "algorithm", "strength": "256"}}]})
        self.assertEqual([item.name for item in catalog.algorithms], ["AES"])
        self.assertEqual(catalog.algorithms[0].strength, "256")

    def test_g0693_ml_bom(self):
        bom = sc.import_ml_bom({"components": [
            {"name": "classifier", "type": "model", "version": "3",
             "training": {"dataset": "corpus", "metrics": {"f1": 0.9}}},
            {"name": "corpus", "type": "dataset", "version": "1"},
        ]})
        self.assertEqual([item.name for item in bom.models], ["classifier"])
        self.assertEqual([item.name for item in bom.datasets], ["corpus"])
        self.assertEqual(bom.models[0].training["metrics"]["f1"], 0.9)

    def test_g0694_compare_boms(self):
        build = {"components": [{"name": "a", "version": "1", "purl": "pkg:generic/a@1"},
                                {"name": "b", "version": "1", "purl": "pkg:generic/b@1"}]}
        release = {"components": [{"name": "a", "version": "2", "purl": "pkg:generic/a@2"},
                                  {"name": "c", "version": "1", "purl": "pkg:generic/c@1"}]}
        result = sc.compare_boms(release, build)
        self.assertEqual([item.name for item in result.added], ["c"])
        self.assertEqual([item.name for item in result.removed], ["b"])
        self.assertEqual([(item.before_version, item.after_version) for item in result.changed],
                         [("1", "2")])

    def test_g0695_signature_policy(self):
        policy = {"required": True, "allowed_key_ids": ["k1"]}
        report = sc.check_signature_policy(
            {"ok": {"signature": {"status": "valid", "key_id": "k1"}},
             "bad": {}}, policy)
        self.assertTrue(report.results[0].compliant)
        self.assertFalse(report.results[1].compliant)

    def test_g0696_transparency(self):
        report = sc.assess_provenance_transparency(
            {"builder": "b", "source_uri": "https://example/src",
             "subject_digest": "sha256:abc", "materials": [{"uri": "a"}],
             "parameters": {"ref": "main"}})
        self.assertTrue(report.transparent)
        self.assertEqual(report.level, "completa")
        self.assertIn("não afirma segurança", report.claim)

    def test_g0697_scope_filter(self):
        document = {"format": "CycloneDX", "version": "1.5", "name": "demo",
                    "components": [
                        {"name": "dev", "version": "1", "extra": {"scope": "development"}},
                        {"name": "prod", "version": "2", "extra": {}},
                    ]}
        self.assertEqual([item.name for item in sc.filter_sbom_by_scope(document, "production").components],
                         ["prod"])
        with self.assertRaises(ValidationError):
            sc.filter_sbom_by_scope(document, "unknown")

    def test_g0698_component_index(self):
        shared = {"name": "shared", "version": "1", "purl": "pkg:generic/shared@1"}
        projects = {"p1": {"components": [shared]}, "p2": {"components": [shared]}}
        entries = sc.build_component_index(projects).entries
        self.assertEqual([(item.key, item.reuse_count) for item in entries],
                         [("pkg:generic/shared@1", 2)])

    def test_g0699_text_diff(self):
        before = {"name": "before", "components": [
            {"name": "a", "version": "1", "purl": "pkg:generic/a@1"},
            {"name": "b", "version": "1", "purl": "pkg:generic/b@1"}]}
        after = {"name": "after", "components": [
            {"name": "a", "version": "2", "purl": "pkg:generic/a@2"},
            {"name": "c", "version": "1", "purl": "pkg:generic/c@1"}]}
        diff = sc.sbom_diff_text(before, after)
        self.assertIn("+ c@1", diff.text)
        self.assertIn("- b@1", diff.text)
        self.assertIn("~ a: 1 -> 2", diff.text)

    def test_g0700_fixtures(self):
        fixtures = sc.schema_fixtures()
        self.assertEqual(len(fixtures), 9)
        fixtures["cyclonedx_json"]["components"].clear()
        self.assertTrue(sc.schema_fixtures()["cyclonedx_json"]["components"])


if __name__ == "__main__":
    unittest.main()
