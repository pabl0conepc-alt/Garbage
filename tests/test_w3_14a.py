"""Testes sintéticos da área 14 (G-0654 a G-0675), somente stdlib/offline.

Nenhum teste abre socket, baixa esquema, executa código de artefato ou usa
credenciais reais. As chaves RSA são geradas deterministicamente aqui mesmo.
"""

import base64
import copy
import hashlib
import json
import random
import socket
import subprocess
import textwrap
import unittest
import urllib.request
from functools import lru_cache
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.sbom import (
    SbomDocument,
    import_cyclonedx_json,
    import_cyclonedx_xml,
    import_spdx_json,
)
from garbage_intel.supply_chain import (
    SUPPORTED_CDX_DECLARATIONS,
    associate_vex,
    build_dependency_graph,
    check_license_policy,
    classify_provenance,
    compare_attestation_materials,
    compare_build_release,
    compare_sboms,
    completeness,
    component_identifiers,
    component_identity,
    find_components_missing_metadata,
    find_multi_identifier_components,
    find_unidentified_components,
    find_unsubstantiated_build_steps,
    import_cyclonedx_attestations,
    import_cyclonedx_vex,
    import_cyclonedx_vdr,
    import_intoto_attestation,
    import_slsa_provenance,
    license_ids,
    license_obligations,
    normalize_identifier,
    normalize_swid,
    parse_license_expression,
    unknown_license_components,
    verify_attestation_signature,
    verify_component_hashes,
    verify_provenance_subject,
)

PAYLOAD = b'{"hello":"world"}'
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
OTHER_DIGEST = hashlib.sha256(b"outro").hexdigest()


def bom(components, **extra):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "app", "version": "1.0"}},
        "components": components,
        **extra,
    }


def component(name, version="", purl=None, **extra):
    result = {"type": "library", "bom-ref": name, "name": name, "version": version, **extra}
    if purl:
        result["purl"] = purl
    return result


def spdx(packages, relationships=None):
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo", "documentNamespace": "https://example.example/demo",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: teste"]},
        "packages": packages, "relationships": relationships or [],
    }


def b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


# --- RSA minúsculo, gerado localmente, apenas para testar a verificação -----

def _is_probable_prime(number):
    if number < 2:
        return False
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if number % prime == 0:
            return number == prime
    exponent = number - 1
    odd = 0
    while exponent % 2 == 0:
        exponent //= 2
        odd += 1
    for base in (2, 3, 5, 7, 11, 13):
        value = pow(base, exponent, number)
        if value in (1, number - 1):
            continue
        for _ in range(odd - 1):
            value = value * value % number
            if value == number - 1:
                break
        else:
            return False
    return True


def _prime(rng, bits):
    candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
    while not _is_probable_prime(candidate):
        candidate += 2
    return candidate


@lru_cache(maxsize=1)
def rsa_key():
    rng = random.Random(1408)
    exponent = 65537
    prime_p = _prime(rng, 256)
    prime_q = _prime(rng, 256)
    while prime_q == prime_p:
        prime_q = _prime(rng, 256)
    modulus = prime_p * prime_q
    phi = (prime_p - 1) * (prime_q - 1)
    private = pow(exponent, -1, phi)
    return modulus, exponent, private


def der(tag, payload):
    length = len(payload)
    if length < 128:
        header = bytes((tag, length))
    else:
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes((tag, 0x80 | len(encoded))) + encoded
    return header + payload


def jwk_key():
    modulus, exponent, _ = rsa_key()
    size = (modulus.bit_length() + 7) // 8
    return {
        "kty": "RSA",
        "n": b64url(modulus.to_bytes(size, "big")),
        "e": b64url(exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")),
    }


def pem_key():
    modulus, exponent, _ = rsa_key()
    size = (modulus.bit_length() + 7) // 8

    def integer(value):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return der(0x02, raw)

    rsa = der(0x30, integer(modulus) + integer(exponent))
    algorithm = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + der(0x05, b""))
    spki = der(0x30, algorithm + der(0x03, b"\x00" + rsa))
    body = "\n".join(textwrap.wrap(base64.b64encode(spki).decode("ascii"), 64))
    assert size > 0
    return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n"


def signed_envelope(payload=PAYLOAD, payload_type="application/vnd.in-toto+json"):
    modulus, exponent, private = rsa_key()
    message = f"DSSEv1 {len(payload_type)} {payload_type} {len(payload)} ".encode() + payload
    encoded = (
        b"\x00\x01" + b"\xff" * (len(modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")) - 3 - 51)
        + b"\x00" + bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    )
    signature = pow(int.from_bytes(encoded, "big"), private, modulus).to_bytes(
        (modulus.bit_length() + 7) // 8, "big"
    )
    return {
        "payload": b64url(payload), "payloadType": payload_type,
        "signatures": [{"keyid": "chave-teste", "sig": b64url(signature)}],
    }


def slsa_statement(subjects=None, parameters=None):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects if subjects is not None else [{"name": "app.bin", "digest": {"sha256": DIGEST}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://example.example/build/workflow",
                "externalParameters": {
                    "sourceRef": {"uri": "git+https://example.example/repo@refs/heads/main"},
                    **(parameters or {}),
                },
                "internalParameters": {"runner": "self-hosted"},
                "resolvedDependencies": [{"uri": "git+https://example.example/repo@abc123", "name": "source"}],
            },
            "runDetails": {"builder": {"id": "https://example.example/builder"}, "metadata": {"invocationId": "run-1"}},
        },
    }


# --- G-0654 ----------------------------------------------------------------

class SbomDiffTests(unittest.TestCase):
    def test_added_removed_updated_and_unchanged(self):
        left = bom([
            component("lib", "1.2.3", "pkg:generic/lib@1.2.3", hashes=[{"alg": "SHA-256", "content": DIGEST}]),
            component("old", "0.1"),
        ])
        right = bom([
            component("lib", "1.3.0", "pkg:generic/lib@1.3.0", hashes=[{"alg": "SHA-256", "content": OTHER_DIGEST}]),
            component("new", "2.0", "pkg:generic/new@2.0"),
        ])
        diff = compare_sboms(left, right)
        self.assertTrue(diff.divergent)
        self.assertEqual([item.identity for item in diff.added], ["purl:generic/new"])
        self.assertEqual([item.identity for item in diff.removed], ["old"])
        self.assertEqual([item.identity for item in diff.updated], ["purl:generic/lib"])
        self.assertIn("version", diff.updated[0].changes)
        self.assertIn("hashes", diff.updated[0].changes)
        self.assertEqual(diff.unchanged, ("app",))

    def test_accepts_spdx_and_keeps_distinct_identifiers(self):
        first = import_spdx_json(spdx([
            {"name": "Lib", "SPDXID": "SPDXRef-a", "versionInfo": "1.0", "purl": "pkg:generic/Lib@1.0"},
            {"name": "lib", "SPDXID": "SPDXRef-b", "versionInfo": "1.0", "purl": "pkg:generic/lib@1.0"},
        ]))
        self.assertEqual(component_identity(first.components[0]), "purl:generic/Lib")
        self.assertEqual(component_identity(first.components[1]), "purl:generic/lib")
        self.assertNotEqual(component_identity(first.components[0]), component_identity(first.components[1]))
        diff = compare_sboms(first, first)
        self.assertFalse(diff.divergent)


# --- G-0655 ----------------------------------------------------------------

class DependencyGraphTests(unittest.TestCase):
    def test_transitive_tree_cycles_and_missing_refs(self):
        document = bom(
            [component("lib", "1.0", "pkg:generic/lib@1.0"), component("child", "0.2")],
            dependencies=[
                {"ref": "app", "dependsOn": ["pkg:generic/lib@1.0"]},
                {"ref": "pkg:generic/lib@1.0", "dependsOn": ["child", "ghost"]},
                {"ref": "child", "dependsOn": ["pkg:generic/lib@1.0"]},
            ],
        )
        graph = build_dependency_graph(document)
        self.assertEqual(graph.transitive("app"), ("child", "ghost", "pkg:generic/lib@1.0"))
        self.assertTrue(any("pkg:generic/lib@1.0" in cycle and "child" in cycle for cycle in graph.cycles))
        self.assertEqual(graph.missing_refs, ("ghost",))
        self.assertIn("app", graph.roots)

    def test_spdx_relationships_and_nested_components(self):
        document = import_spdx_json(spdx(
            [
                {"name": "lib", "SPDXID": "SPDXRef-lib", "versionInfo": "1.0"},
                {"name": "child", "SPDXID": "SPDXRef-child", "versionInfo": "0.2"},
            ],
            [{"spdxElementId": "SPDXRef-lib", "relatedSpdxElement": "SPDXRef-child", "relationshipType": "DEPENDS_ON"}],
        ))
        graph = build_dependency_graph(document)
        self.assertEqual(graph.transitive("SPDXRef-lib"), ("SPDXRef-child",))
        with self.assertRaises(ValidationError):
            build_dependency_graph(document, root="SPDXRef-unknown")


# --- G-0656 / G-0657 / G-0658 ----------------------------------------------

class MetadataCompletenessTests(unittest.TestCase):
    def test_unidentified_components_allow_cpe_identifier(self):
        document = bom([
            component("sem-versao"),
            component("com-cpe", "1.0", cpe="cpe:2.3:a:acme:com-cpe:1.0:*:*:*:*:*:*:*"),
        ])
        document["metadata"]["component"]["purl"] = "pkg:generic/app@1.0"
        issues = find_unidentified_components(document)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].component, "sem-versao")
        self.assertEqual(issues[0].reasons, ("missing_version", "missing_package_identifier"))

    def test_completeness_declarations_and_conflict(self):
        document = bom([], metadata={
            "component": {"type": "application", "name": "app", "version": "1.0"},
            "properties": [{"name": "cdx:sbom:completeness", "value": "incomplete"}],
        })
        self.assertEqual(completeness(document).status, "incomplete")
        self.assertEqual(completeness(bom([])).status, "unknown")
        document["metadata"]["properties"].append({"name": "cdx:sbom:completeness", "value": "complete"})
        self.assertEqual(completeness(document).status, "unknown")

    def test_missing_metadata_uses_caller_fields(self):
        document = bom([component("sem-fornecedor", "1.0", "pkg:generic/x@1.0")])
        issues = find_components_missing_metadata(document, require=["supplier", "hash"])
        self.assertEqual(issues[0].reasons, ("missing_supplier", "missing_hash"))
        self.assertEqual(find_components_missing_metadata(document, require=["license"])[0].reasons, ("missing_license",))
        with self.assertRaises(ValidationError):
            find_components_missing_metadata(document, require=["risk"])


# --- G-0659 / G-0660 / G-0661 ----------------------------------------------

class IdentifierAndHashTests(unittest.TestCase):
    def test_identifier_normalization_keeps_kinds_and_case(self):
        purl = normalize_identifier(" PKG:Generic/Name@V1?b=2&a=1#sub ")
        self.assertEqual(purl.kind, "purl")
        self.assertEqual(purl.parts["type"], "generic")
        self.assertEqual(purl.parts["identity"], "purl:generic/Name")
        self.assertEqual(purl.parts["qualifiers"], {"a": "1", "b": "2"})
        self.assertNotEqual(normalize_identifier("pkg:generic/Name@V1").key, normalize_identifier("pkg:generic/name@V1").key)
        self.assertNotEqual(normalize_identifier("pkg:generic/name@V1").key,
                            normalize_identifier("pkg:generic/name@V2").key)
        self.assertNotEqual(normalize_identifier("cpe:2.3:a:a:b:1:*:*:*:*:*:*:*").key,
                            normalize_identifier("cpe:/a:a:b:1").key)
        self.assertEqual(normalize_swid({"tagId": "abc", "name": "lib", "version": "1.0", "tagVersion": "2"}).key,
                         "swid:abc|lib|1.0|2")
        self.assertEqual(normalize_identifier("outro").kind, "unknown")

    def test_component_identifiers_from_extra(self):
        document = import_cyclonedx_json(bom([
            component("lib", "1.0", "pkg:generic/lib@1.0",
                      cpe="cpe:2.3:a:a:lib:1.0:*:*:*:*:*:*:*",
                      swid={"tagId": "x", "name": "lib", "version": "1.0"},
                      externalRefs=[{"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:b:lib:1.0:*:*:*:*:*:*:*"}]),
        ]))
        lib = next(item for item in document.components if item.name == "lib")
        kinds = {item.kind for item in component_identifiers(lib)}
        self.assertEqual(kinds, {"purl", "cpe", "swid"})

    def test_hash_checks_statuses(self):
        document = import_cyclonedx_json(bom([
            component("lib", "1.0", "pkg:generic/lib@1.0", hashes=[
                {"alg": "SHA-256", "content": DIGEST}, {"alg": "INVALID", "content": "aa"},
            ]),
            component("outro", "1.0", hashes=[{"alg": "SHA-256", "content": DIGEST}]),
        ]))
        checks = verify_component_hashes(document, {"pkg:generic/lib@1.0": PAYLOAD})
        self.assertEqual([item.status for item in checks], ["unsupported", "match", "missing-artifact"])
        self.assertEqual(checks[1].actual, DIGEST)
        tampered = verify_component_hashes(document, {"outro@1.0": b"errado"})
        self.assertEqual(tampered[-1].status, "mismatch")

    def test_multi_identifier_candidates_are_not_fused(self):
        cpe = "cpe:2.3:a:acme:lib:1.0:*:*:*:*:*:*:*"
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0", cpe=cpe),
            component("lib", "1.0", "pkg:npm/lib@1.0"),
        ])
        report = find_multi_identifier_components(document)
        self.assertEqual(len(report.within), 1)
        self.assertEqual(len(report.across), 1)
        self.assertEqual(report.across[0].basis, "name-version")
        self.assertGreaterEqual(len({item.key for item in report.across[0].identifiers}), 2)


# --- G-0662 / G-0663 / G-0664 ----------------------------------------------

class LicenseTests(unittest.TestCase):
    @staticmethod
    def document():
        return bom([
            component("mit", "1.0", licenses=[{"license": {"id": "MIT"}}]),
            component("gpl", "1.0", licenses=[{"license": {"id": "GPL-3.0-only"}}]),
            component("escolha", "1.0", licenses=[{"expression": "MIT OR Apache-2.0"}]),
            component("personalizado", "1.0", licenses=[{"license": {"name": "LicenseRef-interna"}}]),
            component("sem-licenca", "1.0"),
        ])

    def test_policy_evaluation(self):
        report = check_license_policy(self.document(), {
            "allow": ["MIT", "Apache-2.0"], "deny": ["GPL-3.0-only"], "default": "review",
        })
        by_component = {item.component: item.status for item in report.decisions}
        self.assertEqual(by_component["mit@1.0"], "allowed")
        self.assertEqual(by_component["gpl@1.0"], "denied")
        self.assertEqual(by_component["escolha@1.0"], "allowed")
        self.assertEqual(by_component["personalizado@1.0"], "review")
        self.assertEqual(report.counts["review"], 1)
        node = parse_license_expression("MIT AND GPL-3.0-only")
        self.assertEqual(license_ids(node), ("MIT", "GPL-3.0-only"))
        self.assertEqual(
            check_license_policy(
                bom([component("dupla", "1.0", licenses=[{"expression": "MIT AND GPL-3.0-only"}])]),
                {"allow": ["MIT"], "deny": ["GPL-3.0-only"]},
            ).decisions[0].status,
            "denied",
        )

    def test_unknown_license_is_not_forbidden(self):
        issues = unknown_license_components(self.document())
        reasons = {item.component: item.reason for item in issues}
        self.assertEqual(reasons["personalizado@1.0"], "unrecognized")
        self.assertEqual(reasons["sem-licenca@1.0"], "missing")
        self.assertTrue(all(item.status == "unclassified" for item in issues))
        self.assertFalse(any("proib" in item.status or item.status == "denied" for item in issues))

    def test_obligation_summary(self):
        summary = license_obligations(self.document())
        self.assertGreaterEqual(summary.totals["notice"], 3)
        self.assertEqual(summary.totals["source-disclosure"], 1)
        self.assertEqual(summary.totals["copyleft"], 1)
        self.assertIn("LicenseRef-interna", summary.unrecognized)

    def test_invalid_expression(self):
        with self.assertRaises(ValidationError):
            parse_license_expression("MIT OR")


# --- G-0665 / G-0666 / G-0667 ----------------------------------------------

class VulnerabilityDocumentTests(unittest.TestCase):
    @staticmethod
    def vulnerability_bom(analysis):
        return bom(
            [component("lib", "1.0", "pkg:generic/lib@1.0")],
            vulnerabilities=[{
                "id": "CVE-2026-0001",
                "affects": [{"ref": "pkg:generic/lib@1.0", "versions": ["1.0"]}],
                "analysis": analysis,
            }],
        )

    def test_vex_import_and_association(self):
        vex = import_cyclonedx_vex(self.vulnerability_bom({
            "state": "not_affected", "justification": "code_not_present", "response": ["can_not_fix"],
        }))
        self.assertEqual(vex.entries[0].status, "not_affected")
        self.assertEqual(vex.entries[0].justification, "code_not_present")
        report = associate_vex(vex, bom([component("lib", "1.0", "pkg:generic/lib@1.0")]))
        self.assertEqual(report.associations[0].component, "lib@1.0")
        self.assertEqual(report.associations[0].justification, "code_not_present")
        self.assertEqual(associate_vex(vex, bom([])).unresolved, ("CVE-2026-0001::no-matching-component",))

    def test_vdr_preserves_justifications_and_metadata(self):
        raw = self.vulnerability_bom({
            "state": "resolved", "justification": ["false_positive", "code_not_reachable"],
            "detail": "analise local", "response": ["update"], "firstIssued": "2026-01-01",
            "lastUpdated": "2026-02-01", "workaround": "desabilitar recurso",
        })
        vdr = import_cyclonedx_vdr(raw)
        entry = vdr.entries[0]
        self.assertEqual(entry.justification, "false_positive | code_not_reachable")
        self.assertEqual(entry.workaround, "desabilitar recurso")
        self.assertEqual(entry.extra["analysis"]["detail"], "analise local")

    def test_attestations_only_supported_declarations(self):
        document = bom([], attestations=[
            {
                "summary": "revisão", "assessor": {"name": "Equipe"},
                "attestation": {"designation": "review"},
                "declaration": {"claim": {"text": "revisado"}},
                "evidence": {"identity": [{"name": "ana"}]},
            },
            {"summary": "ignorada", "declaration": {"unknown": {}}},
        ])
        result = import_cyclonedx_attestations(document)
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0].declaration_type, "claim")
        self.assertEqual(result.entries[0].assessor, "Equipe")
        self.assertEqual(result.entries[0].evidence[0]["identity"][0]["name"], "ana")
        self.assertEqual(result.unsupported[0].reason, "unsupported-or-ambiguous-declaration")
        self.assertIn("claim", SUPPORTED_CDX_DECLARATIONS)


# --- G-0668 / G-0669 / G-0670 / G-0671 -------------------------------------

class ProvenanceTests(unittest.TestCase):
    def test_slsa_fields(self):
        provenance = import_slsa_provenance(slsa_statement())
        self.assertEqual(provenance.version, "v1")
        self.assertEqual(provenance.builder_id, "https://example.example/builder")
        self.assertEqual(provenance.build_type, "https://example.example/build/workflow")
        self.assertTrue(provenance.source_uri.startswith("git+https://example.example/repo"))
        self.assertEqual(provenance.parameters["internalParameters"]["runner"], "self-hosted")
        self.assertEqual(provenance.subjects[0].digests["sha256"], DIGEST)
        legado = {
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "buildType": "https://example.example/build/legacy",
            "builder": {"id": "https://example.example/builder-legado"},
            "externalParameters": {"source": "https://example.example/repo@abc"},
            "subject": [{"name": "app.bin", "digest": {"sha256": DIGEST}}],
        }
        antigo = import_slsa_provenance(legado)
        self.assertEqual(antigo.version, "v0.2")
        self.assertEqual(antigo.source_uri, "https://example.example/repo@abc")

    def test_subject_digest_checks(self):
        statement = slsa_statement([
            {"name": "app.bin", "digest": {"sha256": DIGEST}},
            {"name": "ausente.bin", "digest": {"sha256": OTHER_DIGEST}},
        ])
        checks = verify_provenance_subject(statement, {"app.bin": PAYLOAD})
        self.assertEqual([item.status for item in checks], ["match", "missing-artifact"])
        self.assertEqual(verify_provenance_subject(statement, {"ausente.bin": b"errado"})[1].status, "mismatch")

    def test_signature_verification_with_jwk_and_pem(self):
        envelope = signed_envelope()
        self.assertEqual(verify_attestation_signature(envelope, jwk_key()).status, "verified")
        self.assertEqual(verify_attestation_signature(envelope, pem_key()).status, "verified")
        self.assertEqual(verify_attestation_signature(envelope, {"kty": "EC", "crv": "P-256"}).status, "unverifiable")
        self.assertEqual(verify_attestation_signature({"payload": b64url(PAYLOAD)}, jwk_key()).status, "unverifiable")

    def test_wrong_key_and_tampered_payload_are_invalid(self):
        envelope = signed_envelope()
        other = random.Random(99)
        wrong = {"kty": "RSA", "n": b64url(_prime(other, 256).to_bytes(32, "big")), "e": "AQAB"}
        result = verify_attestation_signature(envelope, wrong)
        self.assertEqual(result.status, "invalid")
        tampered = dict(envelope, payload=b64url(b'{"hello":"mudou"}'))
        self.assertEqual(classify_provenance(tampered, jwk_key()).status, "invalid")

    def test_provenance_classification(self):
        statement = slsa_statement()
        self.assertEqual(classify_provenance(statement).status, "unsigned")
        signed = dict(signed_envelope(), predicate=statement["predicate"])
        self.assertEqual(classify_provenance(signed).status, "unverifiable")
        self.assertEqual(classify_provenance(signed, jwk_key()).status, "signed")
        bad = classify_provenance(signed, {"kty": "EC"})
        self.assertEqual(bad.status, "unverifiable")
        self.assertTrue(bad.signature_present)


# --- G-0672 / G-0673 / G-0674 / G-0675 -------------------------------------

class AttestationChainTests(unittest.TestCase):
    def test_intoto_materials_and_products_order(self):
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "app.bin", "digest": {"sha256": DIGEST}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "materials": {"b": {"sha256": OTHER_DIGEST}, "a": {"sha256": DIGEST}},
                "products": {"app.bin": {"sha256": DIGEST}},
            },
        }
        result = import_intoto_attestation(statement)
        self.assertEqual([item.name for item in result.materials], ["b", "a"])
        self.assertEqual(result.products[0].name, "app.bin")
        self.assertEqual(result.subjects[0].hashes[0][1], DIGEST)

    def test_materials_against_sbom(self):
        attestation = import_intoto_attestation({
            "_type": "https://in-toto.io/Statement/v1",
            "predicate": {
                "materials": {
                    "pkg:generic/lib@1.0": {"sha256": DIGEST},
                    "fantasma": {"sha256": OTHER_DIGEST},
                },
            },
        })
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0"),
            component("sem-material", "2.0", "pkg:generic/outro@2.0"),
        ])
        comparison = compare_attestation_materials(attestation, document)
        self.assertEqual([item.basis for item in comparison.matched], ["identifier"])
        self.assertEqual(comparison.materials_without_dependency, ("fantasma",))
        self.assertEqual(comparison.dependencies_without_material, ("app@1.0", "sem-material@2.0"))

    def test_unsubstantiated_build_steps(self):
        provenance = import_slsa_provenance(slsa_statement(parameters={"steps": ["compile", "test", "sign"]}))
        evidence = find_unsubstantiated_build_steps(
            provenance, {"files": ["compile.log"], "evidence": ["sign"], "logs": []}
        )
        self.assertEqual(evidence.supported, ("compile", "sign"))
        self.assertEqual(evidence.unsubstantiated, ("test",))
        self.assertEqual(evidence.steps[0].evidence, ("compile.log",))
        semelhante = find_unsubstantiated_build_steps(
            None, {"files": ["latest.log"]}, steps=["test"]
        )
        self.assertEqual(semelhante.unsubstantiated, ("test",))

    def test_build_release_comparison(self):
        build = {
            "sbom": bom([component("lib", "1.0", "pkg:generic/lib@1.0")]),
            "provenance": slsa_statement(),
            "artifacts": {"app.bin": DIGEST},
        }
        release = {
            "sbom": bom([component("lib", "1.0", "pkg:generic/lib@1.0"), component("new", "1.0")]),
            "provenance": slsa_statement(),
            "artifacts": {"app.bin": OTHER_DIGEST},
        }
        result = compare_build_release(build, release)
        self.assertEqual(result.status, "divergent")
        self.assertEqual(len(result.components.added), 1)
        self.assertEqual(result.subjects[0].status, "digests-changed")
        self.assertEqual(result.metadata, ())
        self.assertEqual(compare_build_release(build, build).status, "consistent")
        with self.assertRaises(ValidationError):
            compare_build_release({}, {})


# --- restrições globais -----------------------------------------------------

class OfflineAndAdditiveTests(unittest.TestCase):
    def test_no_network_is_opened(self):
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0", hashes=[{"alg": "SHA-256", "content": DIGEST}]),
        ], dependencies=[{"ref": "app", "dependsOn": ["pkg:generic/lib@1.0"]}])
        with patch.object(socket, "socket", side_effect=AssertionError("rede não é permitida")):
            compare_sboms(document, document)
            build_dependency_graph(document)
            completeness(document)
            import_cyclonedx_vex(document)
            import_cyclonedx_attestations(document)
            verify_attestation_signature(signed_envelope(), jwk_key())

    def test_existing_sbom_api_is_unchanged(self):
        from garbage_intel import sbom

        expected = {
            "Component", "SbomDocument", "ValidationError", "SbomError",
            "import_cyclonedx_json", "import_cyclonedx_xml",
            "import_spdx_json", "import_spdx_tag_value", "import_spdx_rdf",
        }
        self.assertTrue(expected.issubset(set(sbom.__all__)))
        self.assertIsInstance(import_cyclonedx_json(bom([])), SbomDocument)

    def test_inputs_are_not_mutated(self):
        document = bom([component("lib", "1.0", "pkg:generic/lib@1.0")])
        original = json.dumps(document, sort_keys=True)
        compare_sboms(document, document)
        build_dependency_graph(document)
        import_cyclonedx_vex(document)
        import_cyclonedx_attestations(document)
        self.assertEqual(json.dumps(document, sort_keys=True), original)


# --- lacunas fechadas na auditoria W10 (G-0651..G-0675) ---------------------

class GapRegressionTests(unittest.TestCase):
    """Regressões para lacunas documentadas em docs/W10_GAP_14A.md."""

    XML_BOM = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1" specVersion="1.6">
  <components>
    <component type="library" bom-ref="lib"><name>lib</name><version>1.0</version>
      <purl>pkg:generic/lib@1.0</purl></component>
  </components>
  <vulnerabilities>
    <vulnerability bom-ref="vuln-1"><id>CVE-2026-0001</id>
      <analysis><state>not_affected</state><justification>code_not_present</justification>
        <response>can_not_fix</response><detail>analise local</detail>
        <firstIssued>2026-01-01</firstIssued><lastUpdated>2026-02-01</lastUpdated></analysis>
      <affects><target><ref>pkg:generic/lib@1.0</ref>
        <versions><version>1.0</version></versions></target></affects>
    </vulnerability>
  </vulnerabilities>
  <attestations>
    <attestation><summary>revisao</summary>
      <attestation><designation>review</designation></attestation>
      <declaration><claim><text>revisado</text></claim></declaration>
      <evidence><identity><name>ana</name></identity></evidence>
    </attestation>
  </attestations>
</bom>"""

    def test_xml_vex_vdr_and_attestations_are_imported(self):
        """G-0665/G-0666/G-0667: XML não pode perder entradas singulares."""
        vex = import_cyclonedx_vex(self.XML_BOM)
        self.assertEqual(len(vex.entries), 1)
        entry = vex.entries[0]
        self.assertEqual(entry.status, "not_affected")
        self.assertEqual(entry.justification, "code_not_present")
        self.assertEqual(entry.responses, ("can_not_fix",))
        self.assertEqual(entry.affects[0].ref, "pkg:generic/lib@1.0")
        report = associate_vex(vex, import_cyclonedx_xml(self.XML_BOM))
        self.assertEqual(report.associations[0].component, "lib@1.0")
        self.assertEqual(report.unresolved, ())

        vdr = import_cyclonedx_vdr(self.XML_BOM)
        self.assertEqual(vdr.entries[0].detail, "analise local")
        self.assertEqual(vdr.entries[0].justification, "code_not_present")
        self.assertEqual(vdr.entries[0].first_issued, "2026-01-01")
        self.assertEqual(vdr.entries[0].extra["analysis"]["lastUpdated"], "2026-02-01")

        attestation = import_cyclonedx_attestations(self.XML_BOM)
        self.assertEqual(attestation.entries[0].declaration_type, "claim")
        self.assertEqual(attestation.entries[0].designation, "review")
        self.assertEqual(attestation.entries[0].evidence[0]["identity"]["name"], "ana")
        self.assertEqual(attestation.unsupported, ())

    def test_materials_match_by_normalized_digest(self):
        """G-0673: sha256 (in-toto) e SHA-256 (SBOM) devem casar por digest."""
        attestation = import_intoto_attestation({
            "_type": "https://in-toto.io/Statement/v1",
            "predicate": {"materials": {"artefato-renomeado": {"sha256": DIGEST}}},
        })
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0",
                      hashes=[{"alg": "SHA-256", "content": DIGEST}]),
        ])
        comparison = compare_attestation_materials(attestation, document)
        self.assertEqual([item.basis for item in comparison.matched], ["digest"])
        self.assertEqual(comparison.materials_without_dependency, ())
        self.assertEqual(comparison.dependencies_without_material, ("app@1.0",))

    def test_obligations_resolve_known_spdx_variants(self):
        """G-0664: MIT+ e MIT WITH ... são IDs conhecidos, não desconhecidos."""
        document = bom([
            component("mais", "1.0", licenses=[{"expression": "MIT+"}]),
            component("com-excecao", "1.0", licenses=[{"expression": "MIT WITH Classpath-exception-2.0"}]),
            component("interna", "1.0", licenses=[{"expression": "LicenseRef-interna"}]),
        ])
        summary = license_obligations(document)
        by_component = {item.component: item for item in summary.components}
        self.assertEqual(by_component["mais@1.0"].flags, ("notice",))
        self.assertEqual(by_component["com-excecao@1.0"].flags, ("notice",))
        self.assertEqual(summary.totals["notice"], 2)
        self.assertEqual(summary.unrecognized, ("LicenseRef-interna",))

    def test_purl_qualifier_order_is_canonical(self):
        """G-0659: a chave canônica não depende da ordem dos qualificadores."""
        first = normalize_identifier(" PKG:Generic/Name@V1?b=2&a=1#sub ")
        second = normalize_identifier("pkg:generic/Name@V1?a=1&b=2#sub")
        self.assertEqual(first.key, second.key)
        self.assertEqual(first.parts["qualifiers"], {"a": "1", "b": "2"})
        self.assertNotEqual(first.key, normalize_identifier("pkg:generic/Name@V1?a=9&b=2").key)
        self.assertNotEqual(first.key, normalize_identifier("pkg:generic/Name@V2?a=1&b=2").key)

    def test_invalid_artifact_statuses(self):
        """G-0660/G-0669: bytes ausentes e tipos inválidos são distintos."""
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0",
                      hashes=[{"alg": "SHA-256", "content": DIGEST}]),
        ])
        checks = verify_component_hashes(document, {"pkg:generic/lib@1.0": "nao-sao-bytes"})
        self.assertEqual(checks[0].status, "invalid-artifact")
        statement = slsa_statement()
        subjects = verify_provenance_subject(statement, {"app.bin": "nao-sao-bytes"})
        self.assertEqual(subjects[0].status, "invalid-artifact")

    def test_in_toto_link_format_preserves_materials_and_products(self):
        """G-0672: link in-toto (signed) também preserva materiais e produtos."""
        link = {
            "signed": {
                "_type": "link",
                "materials": [{"name": "b", "sha256": OTHER_DIGEST}, {"name": "a", "sha256": DIGEST}],
                "products": [{"name": "app.bin", "sha256": DIGEST}],
            },
        }
        result = import_intoto_attestation(link)
        self.assertEqual(result.kind, "link")
        self.assertEqual([item.name for item in result.materials], ["b", "a"])
        self.assertEqual([item.name for item in result.products], ["app.bin"])
        self.assertEqual(result.materials[1].hashes[0], ("sha256", DIGEST))

    def test_build_release_reports_metadata_divergence(self):
        """G-0675: builder/fonte mudados divergem mesmo com subjects iguais."""
        def statement(builder):
            return {
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": "app.bin", "digest": {"sha256": DIGEST}}],
                "predicate": {
                    "buildDefinition": {
                        "buildType": "https://example.example/build",
                        "externalParameters": {"source": f"git+https://example.example/repo@{builder}"},
                    },
                    "runDetails": {"builder": {"id": builder}},
                },
            }

        build = {"provenance": statement("builder-a"), "artifacts": {"app.bin": DIGEST}}
        release = {"provenance": statement("builder-b"), "artifacts": {"app.bin": DIGEST}}
        result = compare_build_release(build, release)
        self.assertEqual(result.status, "divergent")
        fields = {item.field for item in result.metadata}
        self.assertIn("builder_id", fields)
        self.assertIn("source_uri", fields)
        self.assertTrue(all(item.status == "changed" for item in result.metadata))
        self.assertEqual(result.subjects[0].status, "unchanged")

    def test_all_public_analyses_are_offline_and_do_not_mutate_inputs(self):
        """Não-objetivos: nenhuma API abre rede/processo nem altera entradas."""
        document = bom([
            component("lib", "1.0", "pkg:generic/lib@1.0",
                      hashes=[{"alg": "SHA-256", "content": DIGEST}],
                      licenses=[{"license": {"id": "MIT"}}]),
        ], dependencies=[{"ref": "app", "dependsOn": ["pkg:generic/lib@1.0"]}])
        statement = slsa_statement()
        envelope = signed_envelope()
        attestation = {"_type": "https://in-toto.io/Statement/v1",
                       "predicate": {"materials": {"lib": {"sha256": DIGEST}}}}
        inputs = {"document": document, "statement": statement,
                  "envelope": envelope, "attestation": attestation}
        before = copy.deepcopy(inputs)
        with patch.object(socket, "socket", side_effect=AssertionError("rede")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("rede")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("rede")), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("processo")):
            compare_sboms(document, document)
            build_dependency_graph(document)
            find_unidentified_components(document)
            completeness(document)
            find_components_missing_metadata(document)
            normalize_identifier("pkg:generic/lib@1.0")
            component_identifiers(import_cyclonedx_json(document).components[-1])
            verify_component_hashes(document, {"pkg:generic/lib@1.0": PAYLOAD})
            find_multi_identifier_components(document)
            check_license_policy(document, {"allow": ["MIT"]})
            unknown_license_components(document)
            license_obligations(document)
            vex = import_cyclonedx_vex(document)
            associate_vex(vex, document)
            import_cyclonedx_vdr(document)
            import_cyclonedx_attestations(document)
            import_slsa_provenance(statement)
            verify_provenance_subject(statement, {"app.bin": PAYLOAD})
            classify_provenance(statement)
            verify_attestation_signature(envelope, jwk_key())
            imported = import_intoto_attestation(attestation)
            compare_attestation_materials(imported, document)
            find_unsubstantiated_build_steps(statement, {"files": ["compile.log"]})
            compare_build_release(
                {"sbom": document, "provenance": statement, "artifacts": {"app.bin": DIGEST}},
                {"sbom": document, "provenance": statement, "artifacts": {"app.bin": DIGEST}},
            )
        self.assertEqual(inputs, before)


if __name__ == "__main__":
    unittest.main()
