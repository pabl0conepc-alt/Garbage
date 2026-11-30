"""Testes sintéticos da área 14, itens G-0676 a G-0700.

Nenhum teste abre rede, executa código de projeto ou baixa esquema. Todos os
dados são construídos aqui; um teste final bloqueia ``socket.socket`` e
verifica que as funções públicas continuam funcionando.
"""

import copy
import inspect
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import supply_chain as sc
from garbage_intel.errors import ValidationError
from garbage_intel.sbom import Component, import_cyclonedx_json

WORKFLOW = """name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      id-token: none
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567
      - uses: ./local-action
"""


class TestW314B(unittest.TestCase):
    # G-0676
    def test_g0676_catalog_ci_workflows(self):
        exported = {"acme/api": {"main": {".github/workflows/ci.yml": WORKFLOW}}}
        catalog = sc.catalog_ci_workflows(exported)
        repo = catalog.repositories[0]
        revision = repo.revisions[0]
        workflow = revision.workflows[0]
        self.assertEqual((repo.name, revision.name, workflow.path),
                         ("acme/api", "main", ".github/workflows/ci.yml"))
        self.assertEqual(workflow.jobs, ("build",))
        self.assertEqual(workflow.uses, ("actions/checkout", "actions/setup-node", "./local-action"))
        self.assertEqual(workflow.permissions, 3)
        self.assertEqual(len(workflow.sha256), 64)
        as_list = sc.catalog_ci_workflows([
            {"repository": "acme/api", "revision": "main",
             "path": ".github/workflows/ci.yml", "content": WORKFLOW},
        ])
        self.assertEqual(as_list.as_dict(), catalog.as_dict())
        with self.assertRaises(ValidationError):
            sc.catalog_ci_workflows([{"revision": "main", "path": "ci.yml", "content": ""}])

    # G-0677
    def test_g0677_analyze_workflow_permissions(self):
        report = sc.analyze_workflow_permissions(WORKFLOW)
        self.assertEqual(
            [(item.scope, item.level, item.owner, item.risky) for item in report.entries],
            [("contents", "read", "workflow", False),
             ("contents", "write", "build", True),
             ("id-token", "none", "build", False)],
        )
        self.assertEqual(report.write_scopes, ("build:contents",))
        self.assertEqual(report.summary["write"], 1)
        self.assertEqual(sc.analyze_workflow_permissions("permissions: read-all\n").entries[0].level,
                         "read-all")
        self.assertFalse(sc.analyze_workflow_permissions(WORKFLOW).entries[0].risky)

    # G-0678
    def test_g0678_mutable_action_refs(self):
        refs = sc.list_action_refs(WORKFLOW)
        self.assertEqual([(item.ref, item.kind, item.mutable) for item in refs],
                         [("v3", "mutable", True),
                          ("0123456789abcdef0123456789abcdef01234567", "pinned", False),
                          ("", "local", False)])
        mutable = sc.find_mutable_action_refs(WORKFLOW)
        self.assertEqual([item.action for item in mutable], ["actions/checkout"])
        self.assertEqual(mutable[0].line, 12)
        unversioned = sc.find_mutable_action_refs("steps:\n  - uses: acme/tool\n")
        self.assertEqual(unversioned[0].kind, "missing-ref")

    # G-0679
    def test_g0679_compare_pinned_action_sha(self):
        digest = "a" * 40
        self.assertTrue(sc.compare_pinned_action_sha("a/b", digest.upper(), digest).match)
        mismatch = sc.compare_pinned_action_sha("a/b", digest, "b" * 40)
        self.assertFalse(mismatch.match)
        self.assertEqual(mismatch.reason, "mismatch")
        self.assertEqual(sc.compare_pinned_action_sha("a/b", "", digest).reason, "missing")
        self.assertEqual(sc.compare_pinned_action_sha("a/b", "abc", digest).reason, "invalid")

    # G-0680
    def test_g0680_import_dependency_manifests(self):
        files = {
            "package.json": json.dumps({
                "dependencies": {"left-pad": "^1.3.0"},
                "devDependencies": {"jest": "29.0.0"},
            }),
            "pnpm-lock.yaml": "lockfileVersion: '6'\npackages:\n  /bar@2.0.0:\n    resolution: {}\n",
            "yarn.lock": '"foo@^1.0.0":\n  version "1.2.3"\n',
            "Cargo.toml": '[dependencies]\nserde = "1.0"\n[dev-dependencies]\ntokio = { version = "1" }\n',
            "go.mod": "module x\n\ngo 1.22\n\nrequire (\n github.com/a/b v1.2.3 // indirect\n)\n",
            "requirements-dev.txt": "pytest==8.0.0\nrequests>=2.0\n",
            "pyproject.toml": '[project]\nname = "demo"\ndependencies = [\n  "numpy==1.26",\n]\n',
            "unknown.unknown": "ignore me",
        }
        result = sc.import_dependency_manifests(files)
        by_name = {item.name: item for item in result.dependencies}
        self.assertEqual({item.ecosystem for item in result.dependencies},
                         {"npm", "cargo", "go", "pypi"})
        self.assertEqual(by_name["left-pad"].version, "1.3.0")
        self.assertEqual(by_name["jest"].scope, "development")
        self.assertEqual(by_name["bar"].version, "2.0.0")
        self.assertEqual(by_name["foo"].version, "1.2.3")
        self.assertEqual(by_name["serde"].ecosystem, "cargo")
        self.assertEqual(by_name["tokio"].scope, "development")
        self.assertEqual(by_name["github.com/a/b"].version, "v1.2.3")
        self.assertEqual(by_name["pytest"].scope, "development")
        self.assertEqual(by_name["numpy"].version, "1.26")
        self.assertEqual(len(result.files), 7)
        broken = sc.import_dependency_manifests({"package.json": "{not json"})
        self.assertTrue(broken.files[0].error)

    # G-0681
    def test_g0681_diff_lockfiles(self):
        diff = sc.diff_lockfiles("foo==1.0\nbar==2.0\n", "foo==1.1\nbaz==3.0\n")
        self.assertEqual([item.name for item in diff.added], ["baz"])
        self.assertEqual([item.name for item in diff.removed], ["bar"])
        self.assertEqual([(item.name, item.before, item.after) for item in diff.updated],
                         [("foo", "1.0", "1.1")])
        same = sc.diff_lockfiles("foo==1.0\n", "foo==1.0\n")
        self.assertEqual(same.unchanged_count, 1)
        self.assertEqual(same.added, ())

    # G-0682
    def test_g0682_git_dependencies_without_immutable_ref(self):
        dependencies = [
            sc.SbomDependency("mutable", "1", "npm", "", "", "git+https://github.com/a/b.git#main"),
            sc.SbomDependency("branch", "1", "npm", "", "", "github:a/b#dev"),
            sc.SbomDependency("pinned", "1", "npm", "", "", "git+https://github.com/a/c.git@abcdef123456"),
            sc.SbomDependency("registry", "1", "npm", "", "", "pkg:npm/d@1"),
        ]
        findings = sc.find_git_dependencies_without_immutable_ref(dependencies)
        self.assertEqual([item.name for item in findings], ["mutable", "branch"])
        self.assertTrue(all("imutável" in item.reason for item in findings))

    # G-0683
    def test_g0683_inventory_package_registries(self):
        dependencies = [
            sc.SbomDependency("a", "1", "npm", "", "", "pkg:npm/a@1"),
            sc.SbomDependency("b", "1", "pypi", "", "", "https://pypi.org/package/b"),
            sc.SbomDependency("c", "1", "go", "", "", "git+https://github.com/o/c.git@abcdef1"),
        ]
        entries = {item.host: item for item in sc.inventory_package_registries(dependencies).entries}
        self.assertEqual(set(entries), {"registry.npmjs.org", "pypi.org", "github.com"})
        self.assertTrue(all(item.known for item in entries.values()))
        self.assertEqual(entries["registry.npmjs.org"].components, ("a",))

    # G-0684
    def test_g0684_undocumented_private_registries(self):
        dependency = sc.SbomDependency("p", "1", "npm", "", "", "https://registry.internal.corp/p")
        findings = sc.find_undocumented_private_registries([dependency])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].host, "registry.internal.corp")
        self.assertIn("privado", findings[0].reason)
        self.assertEqual(sc.find_undocumented_private_registries(
            [dependency], ["registry.internal.corp"]), ())
        self.assertEqual(sc.find_undocumented_private_registries(
            [dependency], ["*.internal.corp"]), ())

    # G-0685
    def test_g0685_compare_package_metadata(self):
        published = {"name": "demo", "version": "1", "license": "MIT", "extraTag": 1}
        repository = {"name": "demo", "version": "2", "license": "MIT", "extraTag": 2}
        result = sc.compare_package_metadata(published, repository)
        statuses = {item.field: (item.status, item.risky) for item in result.differences}
        self.assertEqual(statuses["name"], ("match", False))
        self.assertEqual(statuses["version"], ("mismatch", True))
        self.assertEqual(statuses["license"], ("match", False))
        self.assertEqual(result.uncompared, ("extraTag",))
        self.assertFalse(result.consistent)
        self.assertTrue(sc.compare_package_metadata(published, published).consistent)

    # G-0686
    def test_g0686_recognize_license_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
            (root / "NOTICE.txt").write_text("Acme products\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            notices = sc.recognize_license_notices(root)
            self.assertEqual([item.path for item in notices],
                             ["LICENSE", "NOTICE.txt", "src/LICENSE"])
            self.assertEqual(notices[0].kind, "license")
            self.assertIn("Apache-2.0", notices[0].spdx_ids)
            self.assertEqual(notices[1].kind, "notice")
            self.assertEqual(notices[2].spdx_ids, ("MIT",))
            self.assertEqual(len(notices[0].sha256), 64)

    # G-0687
    def test_g0687_scan_source_sbom_does_not_execute_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements.txt").write_text("flask==3.0\n", encoding="utf-8")
            (root / "app.py").write_text(
                "import os\nimport requests\nfrom PIL import Image\n"
                "raise RuntimeError('must never be executed')\n", encoding="utf-8")
            (root / "index.js").write_text("const x = require('lodash');\n", encoding="utf-8")
            document = sc.scan_source_sbom(root, project_name="demo")
            names = {item.name for item in document.components}
            self.assertEqual(names, {"flask", "requests", "Pillow", "lodash"})
            self.assertNotIn("os", names)
            origins = {item.name: item.extra["origin"] for item in document.components}
            self.assertEqual(origins["flask"], "declared")
            self.assertEqual(origins["requests"], "inferred")
            self.assertEqual(document.name, "demo")
            self.assertEqual(document.extra["declared_count"], 1)

    # G-0688
    def test_g0688_annotate_component_origins(self):
        components = (
            Component("a", "1", "pkg:generic/a@1", (), (), "", {}),
            Component("b", "1", "pkg:generic/b@1", (), (), "", {}),
            Component("c", "1", "pkg:generic/c@1", (), (), "", {"origin": "declared"}),
        )
        marked = sc.annotate_component_origins(components, inferred=["a"], declared=["b"])
        self.assertEqual([sc.component_origin(item) for item in marked],
                         ["inferred", "declared", "declared"])
        self.assertEqual(sc.component_origin(Component("x", "1", "", (), (), "", {})), "unknown")
        self.assertEqual(components[0].extra, {})

    # G-0689
    def test_g0689_report_components_without_verifiable_origin(self):
        components = (
            Component("inferred", "1", "", (), (), "", {"origin": "inferred"}),
            Component("declared", "1", "pkg:generic/d@1", (), (), "", {"origin": "declared"}),
            Component("unknown", "1", "", (), (), "", {}),
        )
        report = sc.report_components_without_verifiable_origin(components)
        self.assertEqual(report.total, 3)
        self.assertEqual(report.verifiable_count, 1)
        self.assertEqual([item.name for item in report.findings], ["inferred", "unknown"])
        self.assertIn("sem hash", report.findings[0].reasons)

    # G-0690
    def test_g0690_hardware_inventory_hbom(self):
        document = sc.import_hardware_inventory({
            "assets": [{"name": "srv-01", "model": "R640", "manufacturer": "Acme",
                        "serial": "SN-1", "firmware": "2.1", "site": "SP"}],
        })
        self.assertEqual(document.kind, "HBOM")
        self.assertEqual(document.components[0].kind, "hardware")
        self.assertEqual(document.components[0].identifiers["serial"], "SN-1")
        self.assertEqual(document.components[0].version, "2.1")
        self.assertEqual(document.components[0].extra["site"], "SP")
        self.assertEqual(len(sc.import_hardware_inventory("[]").components), 0)

    # G-0691
    def test_g0691_service_inventory_saasbom(self):
        document = sc.import_service_inventory({
            "services": [{"name": "mail", "vendor": "Example", "region": "br-sul",
                          "plan": "pro", "dataClassification": "interno"}],
        })
        self.assertEqual(document.kind, "SaaSBOM")
        component = document.components[0]
        self.assertEqual(component.kind, "service")
        self.assertEqual(component.identifiers["vendor"], "Example")
        self.assertEqual(component.identifiers["region"], "br-sul")
        self.assertEqual(component.version, "pro")

    # G-0692
    def test_g0692_crypto_bom_catalog(self):
        catalog = sc.catalog_crypto_bom({"components": [
            {"name": "OpenSSL", "type": "library"},
            {"name": "AES", "type": "algorithm",
             "cryptoProperties": {"assetType": "algorithm", "algorithm": "AES",
                                  "primitive": "block-cipher", "strength": "256"}},
            {"name": "TLS", "type": "protocol", "cryptoProperties": {"algorithm": "TLS 1.3"}},
        ]})
        self.assertEqual([item.name for item in catalog.algorithms], ["AES"])
        self.assertEqual([item.name for item in catalog.libraries], ["OpenSSL"])
        self.assertEqual([item.name for item in catalog.protocols], ["TLS"])
        self.assertEqual(catalog.algorithms[0].strength, "256")
        self.assertEqual(catalog.summary["protocols"], 1)

    # G-0693
    def test_g0693_ml_bom_inventory(self):
        bom = sc.import_ml_bom({"components": [
            {"name": "classifier", "type": "model", "version": "3",
             "framework": "sklearn", "training": {"dataset": "corpus", "metrics": {"f1": 0.9}}},
            {"name": "corpus", "type": "dataset", "version": "1", "source": "local"},
        ]})
        self.assertEqual([item.name for item in bom.models], ["classifier"])
        self.assertEqual([item.name for item in bom.datasets], ["corpus"])
        self.assertEqual(bom.models[0].dataset, "corpus")
        self.assertEqual(bom.models[0].training["metrics"]["f1"], 0.9)
        self.assertEqual(bom.datasets[0].source, "local")

    # G-0694
    def test_g0694_compare_boms(self):
        build = {"components": [
            {"name": "a", "version": "1", "purl": "pkg:generic/a@1"},
            {"name": "b", "version": "1", "purl": "pkg:generic/b@1"},
        ]}
        release = {"components": [
            {"name": "a", "version": "2", "purl": "pkg:generic/a@2"},
            {"name": "c", "version": "1", "purl": "pkg:generic/c@1"},
        ]}
        result = sc.compare_boms(release, build)
        self.assertEqual([item.name for item in result.added], ["c"])
        self.assertEqual([item.name for item in result.removed], ["b"])
        self.assertEqual([(item.name, item.before_version, item.after_version)
                          for item in result.changed], [("a", "1", "2")])
        self.assertEqual(result.summary, {"added": 1, "removed": 1, "changed": 1, "common": 0})

    # G-0695
    def test_g0695_signature_policy(self):
        artifacts = {
            "ok": {"signature": {"status": "valid", "key_id": "k1",
                                 "algorithm": "sha256", "signer": "release-bot"}},
            "bad": {},
        }
        policy = {"required": True, "allowed_key_ids": ["k1"],
                  "required_algorithms": ["sha256"], "required_signers": ["release-bot"]}
        report = sc.check_signature_policy(artifacts, policy)
        self.assertTrue(report.results[0].compliant)
        self.assertFalse(report.results[1].compliant)
        self.assertIn("obrigatória", report.results[1].reasons[0])
        self.assertFalse(report.compliant)
        wrong_key = sc.check_signature_policy(
            {"x": {"signature": {"status": "valid", "key_id": "other"}}}, policy)
        self.assertIn("chave", wrong_key.results[0].reasons[0])

    # G-0696
    def test_g0696_provenance_transparency(self):
        full = {"builder": "builder@example", "source_uri": "https://example/src",
                "subject_digest": "sha256:abc", "materials": [{"uri": "a"}],
                "parameters": {"ref": "main"}}
        report = sc.assess_provenance_transparency(full)
        self.assertTrue(report.transparent)
        self.assertEqual(report.level, "completa")
        self.assertIn("não afirma segurança", report.claim)
        partial = sc.assess_provenance_transparency({"builder": "x"})
        self.assertEqual(partial.missing, ("source_uri", "subject_digest", "materials", "parameters"))
        self.assertEqual(partial.level, "parcial")

    # G-0697
    def test_g0697_filter_sbom_by_scope(self):
        document = {
            "format": "CycloneDX", "version": "1.5", "name": "demo",
            "components": [
                {"name": "dev-tool", "version": "1", "extra": {"scope": "development"}},
                {"name": "runtime-lib", "version": "2", "extra": {"dev": True}},
                {"name": "prod-lib", "version": "3", "extra": {}},
            ],
        }
        production = sc.filter_sbom_by_scope(document, "production")
        self.assertEqual([item.name for item in production.components], ["prod-lib"])
        self.assertEqual(production.extra["original_count"], 3)
        development = sc.filter_sbom_by_scope(document, "dev")
        self.assertEqual([item.name for item in development.components],
                         ["dev-tool", "runtime-lib"])
        with self.assertRaises(ValidationError):
            sc.filter_sbom_by_scope(document, " staging ")

    # G-0698
    def test_g0698_component_index(self):
        shared = {"name": "shared", "version": "1", "purl": "pkg:generic/shared@1"}
        unique = {"name": "unique", "version": "1", "purl": "pkg:generic/unique@1"}
        projects = {"p1": {"components": [shared]}, "p2": {"components": [shared, unique]}}
        reused = sc.build_component_index(projects)
        self.assertEqual([(item.key, item.reuse_count, item.projects) for item in reused.entries],
                         [("pkg:generic/shared@1", 2, ("p1", "p2"))])
        all_entries = sc.build_component_index(projects, reused_only=False)
        self.assertEqual([item.reuse_count for item in all_entries.entries], [2, 1])

    # G-0699
    def test_g0699_sbom_diff_text(self):
        before = {"name": "before", "components": [
            {"name": "a", "version": "1", "purl": "pkg:generic/a@1"},
            {"name": "b", "version": "1", "purl": "pkg:generic/b@1"},
        ]}
        after = {"name": "after", "components": [
            {"name": "a", "version": "2", "purl": "pkg:generic/a@2"},
            {"name": "c", "version": "1", "purl": "pkg:generic/c@1"},
        ]}
        diff = sc.sbom_diff_text(before, after)
        self.assertIn("+ c@1", diff.text)
        self.assertIn("- b@1", diff.text)
        self.assertIn("~ a: 1 -> 2", diff.text)
        self.assertEqual(diff.summary["changed"], 1)

    # G-0700
    def test_g0700_schema_fixtures(self):
        fixtures = sc.schema_fixtures()
        self.assertEqual(set(fixtures), {
            "cyclonedx_json", "cyclonedx_xml", "spdx_json", "spdx_tag_value", "spdx_rdf",
            "hardware_inventory", "service_inventory", "crypto_bom", "ml_bom",
        })
        self.assertEqual(len(import_cyclonedx_json(fixtures["cyclonedx_json"]).components), 2)
        self.assertEqual(sc.import_hardware_inventory(fixtures["hardware_inventory"]).kind, "HBOM")
        fixtures["cyclonedx_json"]["components"].clear()
        self.assertTrue(sc.schema_fixtures()["cyclonedx_json"]["components"])
        self.assertEqual(sc.schema_fixtures(validate=False)["spdx_json"]["name"], "demo")

    # Propriedades transversais
    def test_offline_no_network_and_no_code_execution(self):
        source = inspect.getsource(sc)
        for forbidden in ("import socket", "import requests", "urllib.request",
                          "subprocess", "import httpx"):
            self.assertNotIn(forbidden, source)
        with patch.object(socket, "socket", side_effect=AssertionError("network disabled")):
            sc.catalog_ci_workflows({"r": {"m": {"ci.yml": WORKFLOW}}})
            sc.analyze_workflow_permissions(WORKFLOW)
            sc.import_dependency_manifests({"package.json": '{"dependencies":{"a":"1"}}'})
            sc.schema_fixtures()
            with tempfile.TemporaryDirectory() as directory:
                (Path(directory) / "app.py").write_text("import requests\n", encoding="utf-8")
                sc.scan_source_sbom(directory)

    def test_inputs_are_not_mutated(self):
        exported = {"r": {"m": {"ci.yml": WORKFLOW}}}
        files = {"package.json": '{"dependencies":{"a":"^1"}}'}
        before = {"components": [{"name": "a", "version": "1", "purl": "pkg:generic/a@1"}]}
        after = {"components": [{"name": "a", "version": "2", "purl": "pkg:generic/a@2"}]}
        snapshot = copy.deepcopy((exported, files, before, after))
        sc.catalog_ci_workflows(exported)
        sc.import_dependency_manifests(files)
        sc.compare_boms(after, before)
        sc.filter_sbom_by_scope(before, "production")
        self.assertEqual((exported, files, before, after), snapshot)

    def test_validation_errors(self):
        with self.assertRaises(ValidationError):
            sc._safe_root("/caminho/que/nao/existe")
        with self.assertRaises(ValidationError):
            sc._as_object("no json", "data")
        with self.assertRaises(ValidationError):
            sc._as_text(123, "data")
        with self.assertRaises(ValidationError):
            sc.filter_sbom_by_scope({"components": []}, "unknown")


if __name__ == "__main__":
    unittest.main()
