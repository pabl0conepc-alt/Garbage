"""Testes sintéticos dos importadores de SBOM (área 14 do catálogo).

Nenhum teste baixa documentos ou esquemas: cada adaptador recebe texto/dados
construídos aqui. Os casos verificam a validação declarada, a normalização
comum e a preservação de campos desconhecidos, além da independência entre
os adaptadores.
"""

import copy
import json
import socket
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

from garbage_intel.errors import ValidationError
from garbage_intel.sbom import (
    explain_document,
    import_cyclonedx_json,
    import_cyclonedx_xml,
    import_spdx_json,
    import_spdx_rdf,
    import_spdx_tag_value,
)

SHA256 = "ab" * 32
MD5 = "cd" * 16

CDX_JSON = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
    "version": 1,
    "metadata": {
        "timestamp": "2026-01-01T00:00:00Z",
        "component": {"type": "application", "bom-ref": "app", "name": "web", "version": "2.0"},
    },
    "components": [
        {
            "type": "library",
            "bom-ref": "lib",
            "name": "lib",
            "version": "1.2.3",
            "purl": "pkg:generic/lib@1.2.3",
            "hashes": [{"alg": "SHA-256", "content": SHA256.upper()}, {"alg": "MD5", "content": MD5}],
            "licenses": [{"license": {"id": "MIT"}}, {"expression": "MIT OR Apache-2.0"}],
            "supplier": {"name": "Acme", "url": ["https://acme.example"]},
            "customField": {"nested": [1, 2]},
        },
        {
            "type": "library",
            "bom-ref": "parent",
            "name": "parent",
            "components": [{"type": "library", "name": "child", "version": "0.1"}],
        },
    ],
    "annotations": [{"text": "nota"}],
}

CDX_XML = f'''<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1" serialNumber="urn:uuid:11111111-2222-3333-4444-555555555555">
  <metadata>
    <component type="application" bom-ref="app"><name>web</name><version>2.0</version></component>
  </metadata>
  <components>
    <component type="library" bom-ref="lib">
      <name>lib</name>
      <version>1.2.3</version>
      <purl>pkg:generic/lib@1.2.3</purl>
      <hashes><hash alg="SHA-256">{SHA256.upper()}</hash><hash alg="MD5">{MD5}</hash></hashes>
      <licenses><license><id>MIT</id></license><expression>MIT OR Apache-2.0</expression></licenses>
      <supplier><name>Acme</name><contact><email>supply@acme.example</email></contact></supplier>
      <customThing flag="yes"><inner>value</inner><inner>second</inner></customThing>
      <components><component type="library"><name>child</name><version>0.1</version></component></components>
    </component>
  </components>
  <services><service><name>serviço desconhecido</name></service></services>
</bom>
'''

SPDX_JSON = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "demo",
    "documentNamespace": "https://example.example/spdx/demo",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: Garbage-1.0"]},
    "packages": [{
        "name": "lib",
        "SPDXID": "SPDXRef-lib",
        "versionInfo": "1.2.3",
        "downloadLocation": "NOASSERTION",
        "supplier": "Organization: Acme",
        "originator": "Person: Ana",
        "licenseDeclared": "MIT",
        "licenseConcluded": "NOASSERTION",
        "licenseInfoFromFiles": ["Apache-2.0", "MIT"],
        "checksums": [
            {"algorithm": "SHA256", "checksumValue": SHA256.upper()},
            {"algorithm": "MD5", "checksumValue": MD5},
        ],
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": "pkg:generic/lib@1.2.3",
            },
            {
                "referenceCategory": "SECURITY",
                "referenceType": "cpe23Type",
                "referenceLocator": "cpe:2.3:a:lib:lib:1.2.3:*:*:*:*:*:*:*",
            },
        ],
        "homepage": "https://lib.example",
        "unexpected": {"x": [1, 2]},
    }],
    "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-lib", "relationshipType": "DESCRIBES"}],
}

SPDX_TAG = f'''SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: demo
DocumentNamespace: https://example.example/spdx/demo
Creator: Tool: Garbage-1.0
Created: 2026-01-01T00:00:00Z

##### Package: lib

PackageName: lib
SPDXID: SPDXRef-lib
PackageVersion: 1.2.3
PackageDownloadLocation: NOASSERTION
PackageSupplier: Organization: Acme
PackageChecksum: SHA256: {SHA256.upper()}
PackageLicenseDeclared: MIT
PackageLicenseInfoFromFiles: Apache-2.0
PackageLicenseInfoFromFiles: MIT
ExternalRef: PACKAGE-MANAGER purl pkg:generic/lib@1.2.3
FilesAnalyzed: false
<text>texto livre
<text>segunda linha

##### Package: other

PackageName: other
SPDXID: SPDXRef-other
PackageVersion: 0.1
PackageHomePage: https://other.example
'''

SPDX_RDF = f'''<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#">
  <spdx:SpdxDocument rdf:about="https://example.example/spdx/demo">
    <spdx:specVersion>SPDX-2.3</spdx:specVersion>
    <spdx:name>demo</spdx:name>
    <spdx:dataLicense rdf:resource="http://spdx.org/licenses/CC0-1.0"/>
    <spdx:describesPackage>
      <spdx:Package rdf:about="SPDXRef-lib">
        <spdx:name>lib</spdx:name>
        <spdx:versionInfo>1.2.3</spdx:versionInfo>
        <spdx:downloadLocation>NOASSERTION</spdx:downloadLocation>
        <spdx:supplier>
          <spdx:Agent rdf:about="SPDXRef-org"><spdx:name>Acme</spdx:name></spdx:Agent>
        </spdx:supplier>
        <spdx:checksum>
          <spdx:Checksum>
            <spdx:algorithm rdf:resource="http://spdx.org/rdf/terms#checksumAlgorithm_sha256"/>
            <spdx:checksumValue>{SHA256.upper()}</spdx:checksumValue>
          </spdx:Checksum>
        </spdx:checksum>
        <spdx:licenseDeclared rdf:resource="http://spdx.org/licenses/MIT"/>
        <spdx:licenseInfoFromFiles rdf:resource="http://spdx.org/licenses/Apache-2.0"/>
        <spdx:externalRef>
          <spdx:ExternalRef>
            <spdx:referenceCategory>PACKAGE-MANAGER</spdx:referenceCategory>
            <spdx:referenceType>purl</spdx:referenceType>
            <spdx:referenceLocator>pkg:generic/lib@1.2.3</spdx:referenceLocator>
          </spdx:ExternalRef>
        </spdx:externalRef>
        <spdx:unexpected free="yes">kept</spdx:unexpected>
      </spdx:Package>
    </spdx:describesPackage>
  </spdx:SpdxDocument>
</rdf:RDF>
'''


class CycloneDXJsonTests(unittest.TestCase):
    def test_normalization_and_unknown_fields(self):
        source = copy.deepcopy(CDX_JSON)
        document = import_cyclonedx_json(json.dumps(source))
        self.assertEqual((document.format, document.version, document.name), ("CycloneDX", "1.5", "web"))
        self.assertEqual([item.name for item in document.components], ["web", "lib", "parent", "child"])
        lib = document.components[1]
        self.assertEqual((lib.version, lib.purl, lib.supplier), ("1.2.3", "pkg:generic/lib@1.2.3", "Acme"))
        self.assertEqual(lib.hashes, (("MD5", MD5), ("SHA-256", SHA256)))
        self.assertEqual(lib.licenses, ("MIT", "MIT OR Apache-2.0"))
        self.assertEqual(lib.extra["customField"], {"nested": [1, 2]})
        self.assertEqual(lib.extra["bom-ref"], "lib")
        self.assertEqual(lib.extra["supplier"]["url"], ["https://acme.example"])
        self.assertEqual(document.components[3].extra["parent_bom_ref"], "parent")
        self.assertEqual(document.extra["annotations"], [{"text": "nota"}])
        self.assertEqual(document.extra["metadata"]["timestamp"], "2026-01-01T00:00:00Z")
        self.assertEqual(document["components"][1]["name"], "lib")  # leitura por chave
        source["components"][0]["customField"]["nested"].append(3)
        self.assertEqual(lib.extra["customField"]["nested"], [1, 2])  # cópia, não referência

    def test_accepts_mapping_and_bytes(self):
        self.assertEqual(import_cyclonedx_json(CDX_JSON).components[0].name, "web")
        raw = json.dumps(CDX_JSON).encode("utf-8")
        self.assertEqual(import_cyclonedx_json(raw).version, "1.5")

    def test_declared_schema_is_enforced(self):
        bad_documents = []
        for key in ("bomFormat", "specVersion", "version"):
            broken = copy.deepcopy(CDX_JSON)
            del broken[key]
            bad_documents.append(broken)
        wrong_format = copy.deepcopy(CDX_JSON)
        wrong_format["bomFormat"] = "SPDX"
        bad_documents.append(wrong_format)
        unsupported = copy.deepcopy(CDX_JSON)
        unsupported["specVersion"] = "9.9"
        bad_documents.append(unsupported)
        bad_version = copy.deepcopy(CDX_JSON)
        bad_version["version"] = 0
        bad_documents.append(bad_version)
        bad_component = copy.deepcopy(CDX_JSON)
        del bad_component["components"][0]["name"]
        bad_documents.append(bad_component)
        bad_components = copy.deepcopy(CDX_JSON)
        bad_components["components"] = {"name": "lib"}
        bad_documents.append(bad_components)
        bad_hash = copy.deepcopy(CDX_JSON)
        del bad_hash["components"][0]["hashes"][0]["content"]
        bad_documents.append(bad_hash)
        for broken in bad_documents:
            with self.subTest(broken=broken), self.assertRaises(ValidationError):
                import_cyclonedx_json(broken)
        for invalid in ("{", "[]", 42, None):
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                import_cyclonedx_json(invalid)


class CycloneDXXmlTests(unittest.TestCase):
    def test_namespace_version_and_unknown_fields(self):
        document = import_cyclonedx_xml(CDX_XML.encode("utf-8"))
        self.assertEqual((document.format, document.version, document.name), ("CycloneDX", "1.5", "web"))
        self.assertEqual([item.name for item in document.components], ["web", "lib", "child"])
        lib = document.components[1]
        self.assertEqual((lib.version, lib.purl, lib.supplier), ("1.2.3", "pkg:generic/lib@1.2.3", "Acme"))
        self.assertEqual(lib.hashes, (("MD5", MD5), ("SHA-256", SHA256)))
        self.assertEqual(lib.licenses, ("MIT", "MIT OR Apache-2.0"))
        self.assertEqual(lib.extra["@attrs"]["bom-ref"], "lib")
        self.assertEqual(lib.extra["customThing"], {"@attrs": {"flag": "yes"}, "inner": ["value", "second"]})
        self.assertEqual(lib.extra["supplier"]["contact"]["email"], "supply@acme.example")
        self.assertEqual(document.components[2].extra["parent_bom_ref"], "lib")
        self.assertEqual(document.extra["services"]["service"]["name"], "serviço desconhecido")
        self.assertTrue(document.extra["serialNumber"].startswith("urn:uuid:"))

    def test_validation(self):
        for invalid in (
            CDX_XML.replace("<bom ", "<bomx "),
            CDX_XML.replace("bom/1.5", "bom/9.9"),
            CDX_XML.replace('xmlns="http://cyclonedx.org/schema/bom/1.5" ', ""),
            CDX_XML.replace(' version="1"', ""),
            CDX_XML.replace("<name>lib</name>", ""),
            "<bom",
        ):
            with self.subTest(invalid=invalid[:60]), self.assertRaises(ValidationError):
                import_cyclonedx_xml(invalid)
        with self.assertRaises(ValidationError):
            import_cyclonedx_xml(None)


class SpdxJsonTests(unittest.TestCase):
    def test_normalization_and_unknown_fields(self):
        document = import_spdx_json(SPDX_JSON)
        self.assertEqual((document.format, document.version, document.name), ("SPDX", "SPDX-2.3", "demo"))
        self.assertEqual(len(document.components), 1)
        lib = document.components[0]
        self.assertEqual((lib.name, lib.version, lib.purl, lib.supplier), ("lib", "1.2.3", "pkg:generic/lib@1.2.3", "Acme"))
        self.assertEqual(lib.hashes, (("MD5", MD5), ("SHA-256", SHA256)))
        self.assertEqual(lib.licenses, ("MIT", "Apache-2.0"))  # NOASSERTION descartado
        self.assertEqual(lib.extra["homepage"], "https://lib.example")
        self.assertEqual(lib.extra["unexpected"], {"x": [1, 2]})
        self.assertEqual(lib.extra["downloadLocation"], "NOASSERTION")
        self.assertEqual(document.extra["dataLicense"], "CC0-1.0")
        self.assertEqual(document.extra["creationInfo"]["creators"], ["Tool: Garbage-1.0"])

    def test_originator_is_used_when_supplier_is_noassertion(self):
        source = copy.deepcopy(SPDX_JSON)
        source["packages"][0]["supplier"] = "NOASSERTION"
        source["packages"][0]["originator"] = "Organization: Acme"
        lib = import_spdx_json(source).components[0]
        self.assertEqual(lib.supplier, "Acme")  # Organization: Acme do originator

    def test_validation(self):
        bad_documents = []
        for key in ("spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo"):
            broken = copy.deepcopy(SPDX_JSON)
            del broken[key]
            bad_documents.append(broken)
        unsupported = copy.deepcopy(SPDX_JSON)
        unsupported["spdxVersion"] = "SPDX-2.1"
        bad_documents.append(unsupported)
        no_identifier = copy.deepcopy(SPDX_JSON)
        del no_identifier["packages"][0]["SPDXID"]
        bad_documents.append(no_identifier)
        bad_checksum = copy.deepcopy(SPDX_JSON)
        del bad_checksum["packages"][0]["checksums"][0]["checksumValue"]
        bad_documents.append(bad_checksum)
        for broken in bad_documents:
            with self.subTest(broken=broken), self.assertRaises(ValidationError):
                import_spdx_json(broken)
        for invalid in ("{", "[]", None):
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                import_spdx_json(invalid)


class SpdxTagValueTests(unittest.TestCase):
    def test_packages_repeated_fields_and_multiline_text(self):
        document = import_spdx_tag_value(SPDX_TAG)
        self.assertEqual((document.format, document.version, document.name), ("SPDX", "SPDX-2.2", "demo"))
        self.assertEqual([item.name for item in document.components], ["lib", "other"])
        lib = document.components[0]
        self.assertEqual((lib.version, lib.purl, lib.supplier), ("1.2.3", "pkg:generic/lib@1.2.3", "Acme"))
        self.assertEqual(lib.hashes, (("SHA-256", SHA256),))
        self.assertEqual(lib.licenses, ("MIT", "Apache-2.0"))
        self.assertEqual(lib.extra["FilesAnalyzed"], "false")
        self.assertEqual(lib.extra["PackageDownloadLocation"], "NOASSERTION")
        self.assertEqual(lib.extra["_text"], ["texto livre", "segunda linha"])
        self.assertEqual(document.components[1].extra["PackageHomePage"], "https://other.example")
        self.assertEqual(document.extra["Creator"], "Tool: Garbage-1.0")

    def test_originator_is_used_when_supplier_is_noassertion(self):
        text = SPDX_TAG.replace("PackageSupplier: Organization: Acme", "PackageSupplier: NOASSERTION\nPackageOriginator: Organization: Acme")
        lib = import_spdx_tag_value(text).components[0]
        self.assertEqual(lib.supplier, "Acme")

    def test_validation_and_independent_parser(self):
        with patch("garbage_intel.sbom.json.loads", side_effect=AssertionError("JSON não deve ser usado")):
            self.assertEqual(import_spdx_tag_value(SPDX_TAG).components[0].name, "lib")
            self.assertEqual(import_spdx_rdf(SPDX_RDF).components[0].name, "lib")
        for invalid in (
            SPDX_TAG.replace("SPDXVersion: SPDX-2.2\n", ""),
            SPDX_TAG.replace("SPDX-2.2", "SPDX-2.1"),
            SPDX_TAG.replace("DocumentName: demo\n", ""),
            SPDX_TAG.replace("SPDXID: SPDXRef-lib\n", ""),
            SPDX_TAG.replace("FilesAnalyzed: false", "FilesAnalyzed false"),
        ):
            with self.subTest(invalid=invalid[:60]), self.assertRaises(ValidationError):
                import_spdx_tag_value(invalid)


class SpdxRdfTests(unittest.TestCase):
    def test_packages_resources_and_unknown_fields(self):
        document = import_spdx_rdf(SPDX_RDF)
        self.assertEqual((document.format, document.version, document.name), ("SPDX", "SPDX-2.3", "demo"))
        self.assertEqual(len(document.components), 1)
        lib = document.components[0]
        self.assertEqual((lib.name, lib.version, lib.purl, lib.supplier), ("lib", "1.2.3", "pkg:generic/lib@1.2.3", "Acme"))
        self.assertEqual(lib.hashes, (("SHA-256", SHA256),))
        self.assertEqual(lib.licenses, ("MIT", "Apache-2.0"))
        self.assertEqual(lib.extra["unexpected"], {"@attrs": {"free": "yes"}, "#text": "kept"})
        self.assertEqual(lib.extra["@attrs"]["rdf:about"], "SPDXRef-lib")
        self.assertEqual(document.extra["dataLicense"]["@resource"], "http://spdx.org/licenses/CC0-1.0")

    def test_originator_is_used_when_supplier_is_noassertion(self):
        text = SPDX_RDF.replace(
            "<spdx:supplier>\n          <spdx:Agent rdf:about=\"SPDXRef-org\"><spdx:name>Acme</spdx:name></spdx:Agent>\n        </spdx:supplier>",
            "<spdx:supplier>NOASSERTION</spdx:supplier>",
        ) + ""
        text = text.replace(
            "<spdx:licenseDeclared rdf:resource=\"http://spdx.org/licenses/MIT\"/>",
            "<spdx:originator>Organization: Acme</spdx:originator>\n        <spdx:licenseDeclared rdf:resource=\"http://spdx.org/licenses/MIT\"/>",
        )
        lib = import_spdx_rdf(text).components[0]
        self.assertEqual(lib.supplier, "Acme")

    def test_validation(self):
        for invalid in (
            SPDX_RDF.replace("<rdf:RDF", "<rdf:Other"),
            SPDX_RDF.replace("22-rdf-syntax-ns#", "22-rdf-syntax-ns-errado#"),
            SPDX_RDF.replace("<spdx:specVersion>SPDX-2.3</spdx:specVersion>", ""),
            SPDX_RDF.replace("SPDX-2.3", "SPDX-2.1"),
            SPDX_RDF.replace("<spdx:name>demo</spdx:name>", ""),
            SPDX_RDF.replace("<spdx:name>lib</spdx:name>", ""),
            "<rdf:RDF",
        ):
            with self.subTest(invalid=invalid[:60]), self.assertRaises(ValidationError):
                import_spdx_rdf(invalid)


class SharedBehaviorTests(unittest.TestCase):
    def test_xml_adapters_reject_dtd_entities_and_unbounded_input(self):
        payload = (
            '<!DOCTYPE bom [<!ENTITY x "EXPANDED">]>'
            '<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
            '<components><component type="library"><name>&x;</name></component></components></bom>'
        )
        for importer in (import_cyclonedx_xml, import_spdx_rdf):
            with self.subTest(importer=importer.__name__), self.assertRaisesRegex(
                ValidationError, "DTD or entity"
            ):
                importer(payload)
        with patch("garbage_intel.sbom.MAX_XML_BYTES", 10):
            with self.assertRaisesRegex(ValidationError, "exceeds"):
                import_cyclonedx_xml(CDX_XML)

    def test_adapters_do_not_use_each_others_parsers(self):
        with patch.object(ET, "fromstring", side_effect=AssertionError("XML não deve ser usado")):
            self.assertEqual(import_cyclonedx_json(CDX_JSON).version, "1.5")
            self.assertEqual(import_spdx_json(SPDX_JSON).version, "SPDX-2.3")
            self.assertEqual(import_spdx_tag_value(SPDX_TAG).version, "SPDX-2.2")
        with patch("garbage_intel.sbom.json.loads", side_effect=AssertionError("JSON não deve ser usado")):
            self.assertEqual(import_cyclonedx_xml(CDX_XML).version, "1.5")
            self.assertEqual(import_spdx_tag_value(SPDX_TAG).version, "SPDX-2.2")
            self.assertEqual(import_spdx_rdf(SPDX_RDF).version, "SPDX-2.3")

    def test_no_network_access(self):
        def blocked(*args, **kwargs):
            raise AssertionError("o importador não deve abrir conexões")

        documents = (
            lambda: import_cyclonedx_json(CDX_JSON),
            lambda: import_cyclonedx_xml(CDX_XML),
            lambda: import_spdx_json(SPDX_JSON),
            lambda: import_spdx_tag_value(SPDX_TAG),
            lambda: import_spdx_rdf(SPDX_RDF),
        )
        with patch.object(socket.socket, "connect", side_effect=blocked):
            for build in documents:
                self.assertTrue(build().components)

    def test_same_component_across_the_five_adapters(self):
        cdx_json = {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{
                "type": "library", "name": "lib", "version": "1.2.3",
                "purl": "pkg:generic/lib@1.2.3",
                "hashes": [{"alg": "SHA-256", "content": SHA256}],
                "licenses": [{"license": {"id": "MIT"}}],
                "supplier": {"name": "Acme"},
            }],
        }
        cdx_xml = f'''<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components>
        <component type="library"><name>lib</name><version>1.2.3</version>
        <purl>pkg:generic/lib@1.2.3</purl><hashes><hash alg="SHA-256">{SHA256}</hash></hashes>
        <licenses><license><id>MIT</id></license></licenses>
        <supplier><name>Acme</name></supplier></component></components></bom>'''
        spdx_json = {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "demo", "documentNamespace": "urn:demo",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: Garbage"]},
            "packages": [{
                "name": "lib", "SPDXID": "SPDXRef-lib", "versionInfo": "1.2.3",
                "supplier": "Organization: Acme", "licenseDeclared": "MIT",
                "checksums": [{"algorithm": "SHA256", "checksumValue": SHA256}],
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                    "referenceLocator": "pkg:generic/lib@1.2.3",
                }],
            }],
        }
        spdx_tag = f'''SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: demo
PackageName: lib
SPDXID: SPDXRef-lib
PackageVersion: 1.2.3
PackageSupplier: Organization: Acme
PackageChecksum: SHA256: {SHA256}
PackageLicenseDeclared: MIT
ExternalRef: PACKAGE-MANAGER purl pkg:generic/lib@1.2.3
'''
        spdx_rdf = f'''<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#">
        <spdx:SpdxDocument><spdx:specVersion>SPDX-2.3</spdx:specVersion><spdx:name>demo</spdx:name>
        <spdx:Package rdf:about="SPDXRef-lib"><spdx:name>lib</spdx:name>
        <spdx:versionInfo>1.2.3</spdx:versionInfo><spdx:supplier>Acme</spdx:supplier>
        <spdx:checksum><spdx:Checksum>
        <spdx:algorithm rdf:resource="http://spdx.org/rdf/terms#checksumAlgorithm_sha256"/>
        <spdx:checksumValue>{SHA256}</spdx:checksumValue></spdx:Checksum></spdx:checksum>
        <spdx:licenseDeclared rdf:resource="http://spdx.org/licenses/MIT"/>
        <spdx:externalRef><spdx:ExternalRef>
        <spdx:referenceCategory>PACKAGE-MANAGER</spdx:referenceCategory>
        <spdx:referenceType>purl</spdx:referenceType>
        <spdx:referenceLocator>pkg:generic/lib@1.2.3</spdx:referenceLocator>
        </spdx:ExternalRef></spdx:externalRef></spdx:Package></spdx:SpdxDocument></rdf:RDF>'''

        def core(component):
            return (
                component.name, component.version, component.purl,
                component.hashes, component.licenses, component.supplier,
            )

        normalized = [
            core(import_cyclonedx_json(cdx_json).components[0]),
            core(import_cyclonedx_xml(cdx_xml).components[0]),
            core(import_spdx_json(spdx_json).components[0]),
            core(import_spdx_tag_value(spdx_tag).components[0]),
            core(import_spdx_rdf(spdx_rdf).components[0]),
        ]
        self.assertTrue(all(item == normalized[0] for item in normalized), normalized)


class ExplainDocumentTests(unittest.TestCase):
    def test_explains_cyclonedx_components(self):
        document = import_cyclonedx_json({
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": [
                {"name": "a", "version": "1", "purl": "pkg:generic/a@1",
                 "licenses": [{"license": {"id": "MIT"}}]},
                {"name": "b", "purl": "pkg:generic/a@1"},
            ],
        })
        result = explain_document(document)
        self.assertEqual(result["facts"]["components"], 2)
        self.assertEqual(result["facts"]["unique_purls"], 1)
        self.assertEqual(result["facts"]["duplicate_purls"], 1)
        self.assertEqual(result["facts"]["missing_version"], 1)
        self.assertEqual(result["facts"]["missing_supplier"], 2)
        self.assertEqual(result["facts"]["missing_license"], 1)
        self.assertEqual(result["facts"]["licenses"], {"MIT": 1})
        self.assertIn("duplicate_purls", result["reason_codes"])
        self.assertIn("no_relationships", result["reason_codes"])
        self.assertEqual(result, explain_document(document))

    def test_explains_spdx_relationships(self):
        document = import_spdx_json(SPDX_JSON)
        result = explain_document(document)
        self.assertEqual(result["facts"]["relationship_types"], {"DESCRIBES": 1})
        self.assertEqual(result["facts"]["relationships"], 1)
        self.assertIn("relationships_present", result["reason_codes"])
        tag_text = SPDX_TAG.replace(
            "##### Package: lib",
            "Relationship: SPDXRef-lib DEPENDS_ON SPDXRef-doc\n"
            "Relationship: SPDXRef-lib CONTAINS SPDXRef-doc\n\n"
            "##### Package: lib",
        )
        tag = import_spdx_tag_value(tag_text)
        self.assertEqual(explain_document(tag)["facts"]["relationship_types"],
                         {"CONTAINS": 1, "DEPENDS_ON": 1})

    def test_rejects_non_document(self):
        with self.assertRaises(ValidationError):
            explain_document({"format": "SPDX"})


if __name__ == "__main__":
    unittest.main()
