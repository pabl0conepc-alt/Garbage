"""Testes de garbage_intel/modules/xint_techint.py (TECHINT).

FETCH mockado; fixtures sintéticas; sem rede ao vivo.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import tempfile
import unittest
import zipfile

from garbage_intel import errors as _errors
from garbage_intel.modules import xint_techint as m
from garbage_intel.net import FetchResult, NetworkError

_MockNetworkError = NetworkError
ValidationError = _errors.ValidationError


class _StubFetch:
    """Fetch que devolve fixtures por trecho da URL."""

    def __init__(self, mapping: dict[str, bytes | str]):
        self.mapping = mapping

    def __call__(self, url, **kwargs):
        for agulha, corpo in self.mapping.items():
            if agulha in url:
                if isinstance(corpo, str):
                    corpo = corpo.encode("utf-8")
                return FetchResult(
                    url, url, 200, {}, corpo,
                    hashlib.sha256(corpo).hexdigest(), "192.0.2.1", 1, [],
                )
        return FetchResult(
            url, url, 404, {}, b"{}",
            hashlib.sha256(b"{}").hexdigest(), "192.0.2.1", 1, [],
        )


class _ErrorFetch:
    """Fetch que simula falha de rede."""

    def __call__(self, url, **kwargs):
        raise _MockNetworkError("rede indisponível (teste)")


class _BaseTest(unittest.TestCase):
    def setUp(self):
        self._fetch_original = m.FETCH
        self._psl_original = m._PSL_CACHE
        m._PSL_CACHE = None

    def tearDown(self):
        m.FETCH = self._fetch_original
        m._PSL_CACHE = self._psl_original

    def stub(self, mapping):
        m.FETCH = _StubFetch(mapping)


def _zip_bytes(nome_arquivo: str, conteudo: bytes | str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(nome_arquivo, conteudo)
    return buf.getvalue()


_CVE_FIXTURE = {
    "cveMetadata": {"cveId": "CVE-2024-1234", "state": "PUBLISHED",
                    "assignerShortName": "MITRE", "datePublished": "2024-01-01T00:00:00Z"},
    "containers": {"cna": {
        "descriptions": [{"lang": "en", "value": "Vulnerabilidade de teste"}],
        "affected": [{"vendor": "exemplo", "product": "produto",
                      "versions": [{"version": "1.0", "status": "affected"}]}],
        "references": [{"url": "https://example.com/ref"}],
        "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                  "vectorString": "CVSS:3.1/AV:N/AC:L"}}],
    }},
}


class TestVulnsPadroes(_BaseTest):
    def test_cve_record_fetch(self):
        self.stub({"cveawg.mitre.org": json.dumps(_CVE_FIXTURE)})
        res = m.techint_cve_record_fetch("CVE-2024-1234")
        self.assertTrue(res["ok"])
        self.assertEqual(res["cve"], "CVE-2024-1234")
        self.assertEqual(res["estado"], "PUBLISHED")
        self.assertEqual(res["descricao"], "Vulnerabilidade de teste")
        self.assertEqual(res["referencias"], ["https://example.com/ref"])
        self.assertEqual(res["metricas"][0]["pontuacao"], 9.8)

    def test_cve_invalido(self):
        with self.assertRaises(ValidationError):
            m.techint_cve_record_fetch("CVE-123")

    def test_cwe_lookup(self):
        self.stub({"cwe-api.mitre.org": json.dumps({"Weakness": {
            "ID": 79, "Name": "Cross-site Scripting", "Description": "teste",
            "Abstraction": "Base", "Structure": "Simple", "Status": "Draft",
            "Common_Consequences": {"Consequence": [{"Description": "x", "Scope": "Confidentiality"}]},
            "Potential_Mitigations": {"Mitigation": [{"Description": "mitigar"}]},
            "Applicable_Platforms": {}}})})
        res = m.techint_cwe_lookup("CWE-79")
        self.assertTrue(res["ok"])
        self.assertEqual(res["cwe_id"], "CWE-79")
        self.assertEqual(res["nome"], "Cross-site Scripting")
        self.assertEqual(res["consequencias"], ["x"])
        self.assertEqual(res["mitigacoes"], ["mitigar"])

    def test_cwe_top25(self):
        self.stub({"cwe-api.mitre.org": json.dumps({"View": {"Members": [
            {"CWE_ID": 79, "Name": "XSS"}, {"CWE_ID": 89, "Name": "SQLi"}]}})})
        res = m.techint_cwe_top25()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["top25"][0]["cwe_id"], "CWE-79")
        self.assertEqual(res["top25"][1]["posicao"], 2)

    def test_cwe_ancestors(self):
        self.stub({"cwe-api.mitre.org": json.dumps([
            {"ID": 707, "Name": "Improper Neutralization", "Levels": 1}])})
        res = m.techint_cwe_ancestors(79)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["ancestrais"][0]["cwe_id"], "CWE-707")

    def test_capec_attack_pattern(self):
        xml = ('<capec:Catalog xmlns:capec="http://capec.mitre.org/capec-3">'
               '<Attack_Pattern ID="100" Name="Teste" Status="Stable">'
               '<Description>desc</Description><Prerequisites>pré</Prerequisites>'
               '<Mitigations>mit</Mitigations></Attack_Pattern></capec:Catalog>')
        self.stub({"capec.mitre.org": _zip_bytes("capec_latest.xml", xml)})
        res = m.techint_capec_attack_pattern(100)
        self.assertTrue(res["ok"])
        self.assertEqual(res["capec_id"], "CAPEC-100")
        self.assertEqual(res["nome"], "Teste")
        self.assertEqual(res["descricao"], "desc")

    def test_capec_nao_encontrado(self):
        xml = ('<capec:Catalog xmlns:capec="http://capec.mitre.org/capec-3">'
               '<Attack_Pattern ID="100" Name="Teste"><Description>desc</Description>'
               '</Attack_Pattern></capec:Catalog>')
        self.stub({"capec.mitre.org": _zip_bytes("capec_latest.xml", xml)})
        res = m.techint_capec_attack_pattern(999)
        self.assertFalse(res["ok"])

    def test_attack_technique_lookup(self):
        self.stub({"raw.githubusercontent.com": json.dumps({"objects": [{
            "type": "attack-pattern", "name": "Phishing", "description": "desc",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}],
            "kill_chain_phases": [{"phase_name": "initial-access"}],
            "x_mitre_platforms": ["Windows"], "revoked": False,
            "x_mitre_deprecated": False}]} )})
        res = m.techint_attack_technique_lookup("T1566")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nome"], "Phishing")
        self.assertEqual(res["tatica"], "initial-access")
        self.assertEqual(res["plataformas"], ["Windows"])

    def test_attack_tactic_list(self):
        self.stub({"raw.githubusercontent.com": json.dumps({"objects": [
            {"type": "x-mitre-tactic", "name": "Initial Access", "description": "d",
             "x_mitre_shortname": "initial-access"},
            {"type": "attack-pattern", "name": "Phishing", "description": "desc",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}],
             "kill_chain_phases": [{"phase_name": "initial-access"}]},
        ]})})
        res = m.techint_attack_tactic_list()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["taticas"][0]["tatica"], "Initial Access")
        self.assertEqual(res["taticas"][0]["total_tecnicas"], 1)

    def test_erro_rede(self):
        m.FETCH = _ErrorFetch()
        res = m.techint_cve_record_fetch("CVE-2024-1234")
        self.assertFalse(res["ok"])
        self.assertIn("error", res)


class TestSupplyChain(_BaseTest):
    def test_deps_package_lookup(self):
        self.stub({"api.deps.dev": json.dumps({
            "versionKey": {"version": "2.0.0"},
            "project": {"homepage": "https://example.com"},
            "versions": [
                {"versionKey": {"version": "1.0.0"}, "licenses": ["MIT"],
                 "publishedAt": "2020-01-01T00:00:00Z"},
                {"versionKey": {"version": "2.0.0"}, "licenses": ["Apache-2.0"],
                 "publishedAt": "2021-01-01T00:00:00Z"}]})})
        res = m.techint_deps_package_lookup("pypi", "requests")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_versoes"], 2)
        self.assertEqual(res["versao_padrao"], "2.0.0")
        self.assertEqual(res["versoes"][0]["licencas"], ["MIT"])

    def test_deps_package_sistema_invalido(self):
        with self.assertRaises(ValidationError):
            m.techint_deps_package_lookup("nuget", "requests")

    def test_deps_dependencies(self):
        self.stub({"api.deps.dev": json.dumps({"nodes": [
            {"versionKey": {"system": "pypi", "name": "requests", "version": "2.0"},
             "relation": "DIRECT", "edges": [{"relation": "DIRECT"}]},
            {"versionKey": {"system": "pypi", "name": "urllib3", "version": "1.0"},
             "relation": "INDIRECT", "edges": []}]})})
        res = m.techint_deps_dependencies("pypi", "requests", "2.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_diretas"], 1)
        self.assertEqual(res["total_transitivas"], 1)
        self.assertEqual(res["diretas"][0]["pacote"], "requests")

    def test_deps_advisory_impact(self):
        self.stub({"api.deps.dev": json.dumps({
            "title": "t", "summary": "s", "severity": "HIGH",
            "publishedAt": "2024-01-01",
            "affectedPackages": [{"versionKey": {"system": "pypi", "name": "requests"},
                                  "affectedVersions": ["<2.0"], "fixedVersion": "2.0"}]})})
        res = m.techint_deps_advisory_impact("GHSA-xxxx-yyyy-zzzz")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_pacotes"], 1)
        self.assertEqual(res["pacotes_afetados"][0]["pacote"], "requests")
        self.assertEqual(res["pacotes_afetados"][0]["corrigido_em"], "2.0")

    def test_deps_hash_lookup(self):
        self.stub({"api.deps.dev": json.dumps({"versions": [
            {"versionKey": {"system": "pypi", "name": "requests", "version": "2.0"}}]})})
        res = m.techint_deps_hash_lookup("a" * 64)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["versoes"][0]["pacote"], "requests")

    def test_pypi_package_info(self):
        self.stub({"pypi.org": json.dumps({
            "info": {"version": "2.31.0", "summary": "s", "license": "Apache-2.0",
                     "author": "a", "home_page": "https://example.com"},
            "urls": [{"filename": "requests-2.31.0.tar.gz", "url": "https://example.com/f",
                      "digests": {"sha256": "abc", "md5": "def"}, "yanked": False}],
            "releases": {"2.31.0": [{"yanked": False}], "2.30.0": [{"yanked": True}]}})})
        res = m.techint_pypi_package_info("requests")
        self.assertTrue(res["ok"])
        self.assertEqual(res["versao_atual"], "2.31.0")
        self.assertEqual(res["yanked"], ["2.30.0"])
        self.assertEqual(res["arquivos"][0]["sha256"], "abc")

    def test_npm_package_info(self):
        self.stub({"registry.npmjs.org": json.dumps({
            "name": "express", "description": "d",
            "dist-tags": {"latest": "4.18.0"},
            "versions": {
                "4.18.0": {"license": "MIT", "dependencies": {"a": "1.0"},
                           "devDependencies": {},
                           "dist": {"tarball": "https://example.com/t",
                                    "integrity": "sha512-xxx"}},
                "4.17.0": {"license": "MIT", "dependencies": {}, "dist": {}}}})})
        res = m.techint_npm_package_info("express")
        self.assertTrue(res["ok"])
        self.assertEqual(res["versao_atual"], "4.18.0")
        self.assertEqual(res["licenca"], "MIT")
        self.assertEqual(res["dependencias"], {"a": "1.0"})
        self.assertEqual(res["tarball"], "https://example.com/t")

    def test_crates_package_info(self):
        self.stub({"crates.io": json.dumps({
            "crate": {"max_version": "1.0.0", "description": "d", "license": "MIT",
                      "downloads": 100, "homepage": "h", "repository": "r"},
            "versions": [{"num": "1.0.0"}, {"num": "0.9.0"}],
            "owners": [{"login": "dono1"}]})})
        res = m.techint_crates_package_info("serde")
        self.assertTrue(res["ok"])
        self.assertEqual(res["versao_atual"], "1.0.0")
        self.assertEqual(res["donos"], ["dono1"])
        self.assertEqual(res["downloads"], 100)

    def test_maven_artifact_search(self):
        self.stub({"search.maven.org": json.dumps({"response": {"numFound": 1, "docs": [
            {"g": "org.apache", "a": "commons", "latestVersion": "1.0",
             "versionCount": 5, "sha1": "abc", "p": "jar", "timestamp": 123}]}})})
        res = m.techint_maven_artifact_search(group_id="org.apache", artifact_id="commons")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["artefatos"][0]["group_id"], "org.apache")
        self.assertEqual(res["artefatos"][0]["versao"], "1.0")

    def test_maven_sem_termo(self):
        with self.assertRaises(ValidationError):
            m.techint_maven_artifact_search()

    def test_rustsec_advisory_lookup(self):
        self.stub({"rustsec.org": json.dumps({
            "title": "t", "package": {"name": "serde"},
            "versions": {"patched": [">=1.0"]}, "description": "d",
            "date": "2024-01-01", "patched": "1.0.1",
            "aliases": ["CVE-2024-1"], "references": ["https://example.com"],
            "severity": "high"})})
        res = m.techint_rustsec_advisory_lookup("RUSTSEC-2024-0001")
        self.assertTrue(res["ok"])
        self.assertEqual(res["crate"], "serde")
        self.assertEqual(res["corrigido_em"], "1.0.1")
        self.assertEqual(res["aliases"], ["CVE-2024-1"])

    def test_rustsec_advisory_search(self):
        self.stub({"api.github.com": json.dumps([
            {"name": "RUSTSEC-2024-0001.md", "type": "file",
             "html_url": "https://example.com/a", "path": "crates/serde/RUSTSEC-2024-0001.md"},
            {"name": "README.txt", "type": "file"}])})
        res = m.techint_rustsec_advisory_search("serde")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["advisories"][0]["advisory_id"], "RUSTSEC-2024-0001")

    def test_go_vuln_check_afetado(self):
        self.stub({"vuln.go.dev": json.dumps([
            {"path": "example.com/mod", "vulns": [
                {"id": "GO-2024-0001", "modified": "2024-01-01", "fixed": "1.2.0"}]}])})
        res = m.techint_go_vuln_check("example.com/mod", "1.0.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["total_afetadas"], 1)
        self.assertTrue(res["vulns"][0]["afetado_nesta_versao"])

    def test_go_vuln_check_corrigido(self):
        self.stub({"vuln.go.dev": json.dumps([
            {"path": "example.com/mod", "vulns": [
                {"id": "GO-2024-0001", "modified": "2024-01-01", "fixed": "1.2.0"}]}])})
        res = m.techint_go_vuln_check("example.com/mod", "1.2.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_afetadas"], 0)

    def test_go_vuln_check_sem_registro(self):
        self.stub({"vuln.go.dev": json.dumps([{"path": "outro/mod", "vulns": []}])})
        res = m.techint_go_vuln_check("example.com/mod", "1.0.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 0)

    def test_debian_cve_status(self):
        self.stub({"security-tracker.debian.org": json.dumps({
            "CVE-2024-1234": {"description": "d", "scope": "s", "releases": {
                "bookworm": {"status": "resolved", "fixed_version": "1.0-1",
                             "urgency": "high", "repositories": ["main"]},
                "bullseye": {"status": "open"}}}})})
        res = m.techint_debian_cve_status("CVE-2024-1234")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status_geral"], "corrigido")
        self.assertEqual(res["releases_corrigidas"], ["bookworm"])
        self.assertEqual(len(res["releases"]), 2)

    def test_debian_package_cves(self):
        html = ("<html><body>CVE-2024-1234 e CVE-2024-1234 e CVE-2023-9999</body></html>")
        self.stub({"security-tracker.debian.org": html})
        res = m.techint_debian_package_cves("openssl")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["cves"][0]["cve_id"], "CVE-2024-1234")

    def test_spdx_license_lookup(self):
        self.stub({"raw.githubusercontent.com": json.dumps({
            "name": "MIT License", "isOsiApproved": True, "isFsfLibre": True,
            "isDeprecatedLicenseId": False, "licenseText": "texto",
            "standardLicenseHeader": "h", "reference": "https://example.com"})})
        res = m.techint_spdx_license_lookup("MIT")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nome"], "MIT License")
        self.assertTrue(res["osi_aprovada"])

    def test_spdx_license_compatibility(self):
        res = m.techint_spdx_license_compatibility("MIT", "Apache-2.0")
        self.assertTrue(res["ok"])
        self.assertTrue(res["compativel"])

    def test_spdx_license_compatibility_desconhecida(self):
        res = m.techint_spdx_license_compatibility("BSD-2-Clause", "CC0-1.0")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["compativel"])


class TestPadroes(_BaseTest):
    def test_iana_port_lookup(self):
        csv = ("Service Name,Port Number,Transport Protocol,Description,Reference,Assignee\n"
               "http,80,tcp,World Wide Web HTTP,rfc,IANA\n"
               "http,80,udp,World Wide Web HTTP,rfc,IANA\n")
        self.stub({"iana.org": csv})
        res = m.techint_iana_port_lookup(80)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        res_tcp = m.techint_iana_port_lookup(80, "tcp")
        self.assertEqual(res_tcp["total"], 1)
        self.assertEqual(res_tcp["servicos"][0]["servico"], "http")

    def test_iana_protocol_number(self):
        csv = ("Decimal,Keyword,Protocol,IPv6 Extension Header,Reference\n"
               "6,TCP,Transmission Control Protocol,,rfc\n")
        self.stub({"iana.org": csv})
        res = m.techint_iana_protocol_number(6)
        self.assertTrue(res["ok"])
        self.assertEqual(res["nome"], "TCP")

    def test_iana_tls_cipher_lookup(self):
        csv = ("Value,Description,DTLS-OK,Reference\n"
               '"0xC0,0x2F",TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,Y,rfc\n')
        self.stub({"iana.org": csv})
        res = m.techint_iana_tls_cipher_lookup("c02f")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nome"], "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")

    def test_iana_media_type_lookup(self):
        csv = ("Name,Template,Reference\n"
               "json,application/json,rfc\n")
        self.stub({"iana.org": csv})
        res = m.techint_iana_media_type_lookup("application/json")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nome"], "json")

    def test_iana_http_status_lookup(self):
        csv = ("Value,Description,Reference\n"
               "200,OK,rfc\n"
               "404,Not Found,rfc\n")
        self.stub({"iana.org": csv})
        res = m.techint_iana_http_status_lookup(404)
        self.assertTrue(res["ok"])
        self.assertEqual(res["frase"], "Not Found")

    def test_iana_pen_lookup(self):
        texto = "12345\n  Test Corp\n  1.3.6.1.4.1.12345\n"
        self.stub({"iana.org": texto})
        res = m.techint_iana_pen_lookup(12345)
        self.assertTrue(res["ok"])
        self.assertEqual(res["organizacao"], "Test Corp")
        self.assertEqual(res["prefixo_oid"], "1.3.6.1.4.1.12345")

    def test_rfc_lookup(self):
        self.stub({"rfc-editor.org": json.dumps({
            "title": "Teste", "status": {"slug": "std"},
            "authors": [{"name": "Autor A"}], "published": "2020-01-01",
            "page_count": 10, "obsoleted_by": [], "updated_by": [],
            "updates": [], "obsoletes": []})})
        res = m.techint_rfc_lookup(2119)
        self.assertTrue(res["ok"])
        self.assertEqual(res["titulo"], "Teste")
        self.assertEqual(res["status"], "std")
        self.assertEqual(res["autores"], ["Autor A"])

    def test_rfc_status_check(self):
        self.stub({"rfc-editor.org": json.dumps({
            "title": "Teste", "status": {"slug": "std"},
            "authors": [{"name": "Autor A"}], "published": "2020-01-01",
            "page_count": 10, "obsoleted_by": [1234], "updated_by": [],
            "updates": [], "obsoletes": []})})
        res = m.techint_rfc_status_check(2119)
        self.assertTrue(res["ok"])
        self.assertTrue(res["obsoleto"])
        self.assertEqual(res["obsoleto_por"], [1234])
        self.assertFalse(res["atualizado"])

    def test_oui_lookup(self):
        csv = ("Registry,Assignment,Organization Name,Organization Address\n"
               "MA-L,001A2B,Test Corp,Address 1\n")
        self.stub({"standards-oui.ieee.org": csv})
        res = m.techint_oui_lookup("00:1A:2B")
        self.assertTrue(res["ok"])
        self.assertEqual(res["fabricante"], "Test Corp")
        self.assertEqual(res["prefixo_mac"], "001A2B")

    def test_oui_invalido(self):
        with self.assertRaises(ValidationError):
            m.techint_oui_lookup("ZZ:ZZ:ZZ")

    def test_tranco_rank_lookup(self):
        zip_bytes = _zip_bytes("top-1m.csv", "1,example.com\n2,google.com\n")
        self.stub({"tranco-list.eu": zip_bytes})
        res = m.techint_tranco_rank_lookup("example.com")
        self.assertTrue(res["ok"])
        self.assertEqual(res["posicao"], 1)
        self.assertFalse(res["no_top_1m"])

    def test_tranco_rank_fora(self):
        zip_bytes = _zip_bytes("top-1m.csv", "1,example.com\n2,google.com\n")
        self.stub({"tranco-list.eu": zip_bytes})
        res = m.techint_tranco_rank_lookup("naoexiste.invalid")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["posicao"])
        self.assertTrue(res["no_top_1m"])

    def test_tranco_list_download(self):
        zip_bytes = _zip_bytes("top-1m.csv", "1,example.com\n2,google.com\n")
        self.stub({"tranco-list.eu": zip_bytes})
        with tempfile.TemporaryDirectory() as tmp:
            res = m.techint_tranco_list_download(cache_dir=tmp)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["tamanho_bytes"], len(zip_bytes))
        self.assertTrue(res["caminho_cache"].endswith(".csv.zip"))

    def test_public_suffix_parse(self):
        psl = "// comentário\ncom\nco.uk\n*.bd\n!www.ck\nck\n"
        self.stub({"publicsuffix.org": psl})
        res = m.techint_public_suffix_parse("www.example.com")
        self.assertTrue(res["ok"])
        self.assertEqual(res["sufixo_publico"], "com")
        self.assertEqual(res["dominio_registravel"], "example.com")
        self.assertEqual(res["subdominio"], "www")

    def test_public_suffix_parse_co_uk(self):
        psl = "// comentário\ncom\nco.uk\n*.bd\n!www.ck\nck\n"
        self.stub({"publicsuffix.org": psl})
        res = m.techint_public_suffix_parse("a.b.co.uk")
        self.assertTrue(res["ok"])
        self.assertEqual(res["sufixo_publico"], "co.uk")
        self.assertEqual(res["dominio_registravel"], "b.co.uk")
        self.assertEqual(res["subdominio"], "a")

    def test_public_suffix_registrable(self):
        psl = "com\nco.uk\n"
        self.stub({"publicsuffix.org": psl})
        res = m.techint_public_suffix_registrable("www.example.com")
        self.assertTrue(res["ok"])
        self.assertEqual(res["dominio_registravel"], "example.com")

    def test_observatory_scan(self):
        self.stub({
            "scan?host=": json.dumps({"scan_id": "abc123"}),
            "getScanResults": json.dumps({
                "state": "FINISHED", "grade": "A", "score": 100,
                "tests": {"content-security-policy": {
                    "pass": True, "score_modifier": 0,
                    "score_description": "d", "recommendation": "r"}}}),
        })
        res = m.techint_observatory_scan("example.com")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nota"], "A")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["total_testes"], 1)
        self.assertTrue(res["testes"][0]["passou"])

    def test_ssllabs_scan(self):
        self.stub({"api.ssllabs.com": json.dumps({
            "status": "READY",
            "endpoints": [{"grade": "A+", "ipAddress": "1.2.3.4",
                           "details": {
                               "cert": {"issuerLabel": "X", "commonNames": ["example.com"],
                                        "notAfter": 123, "sigAlg": "SHA256", "keySize": 2048},
                               "protocols": [{"name": "TLS", "version": "1.2", "id": 771}],
                               "suites": [{"list": [{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                                     "id": 49200, "cipherStrength": 100}]}]}}]})})
        res = m.techint_ssllabs_scan("example.com")
        self.assertTrue(res["ok"])
        self.assertEqual(res["nota"], "A+")
        self.assertEqual(res["endereco_ip"], "1.2.3.4")
        self.assertEqual(res["certificado"]["tamanho_chave"], 2048)
        self.assertEqual(res["total_endpoints"], 1)

    def test_csp_policy_parse(self):
        res = m.techint_csp_policy_parse("default-src 'self'; object-src 'none'")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_diretivas"], 2)
        self.assertTrue(res["inseguro"])  # faltam base-uri e frame-ancestors

    def test_csp_policy_parse_insegura(self):
        res = m.techint_csp_policy_parse("default-src 'self' unsafe-inline")
        self.assertTrue(res["ok"])
        self.assertTrue(res["inseguro"])
        self.assertTrue(any("unsafe-inline" in p for p in res["problemas"]))

    def test_banner_service_identify(self):
        res = m.techint_banner_service_identify("Server: Apache/2.4.41 (Ubuntu)")
        self.assertTrue(res["ok"])
        self.assertEqual(res["servico"], "Apache HTTP Server")
        self.assertEqual(res["versao"], "2.4.41")
        self.assertEqual(res["confianca"], "alta")

    def test_banner_service_identify_ssh(self):
        res = m.techint_banner_service_identify("SSH-2.0-OpenSSH_8.9")
        self.assertTrue(res["ok"])
        self.assertEqual(res["servico"], "OpenSSH")

    def test_banner_service_identify_desconhecido(self):
        res = m.techint_banner_service_identify("XYZ/1.0")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["servico"])
        self.assertEqual(res["confianca"], "baixa")


def _serverhello_bytes() -> bytes:
    """ServerHello sintético: TLS 1.2, cifra 0x1301, exts ALPN (h2) e 0x002b."""
    alpn_valor = struct.pack(">H", 3) + b"\x02h2"
    exts = struct.pack(">HH", 0x0010, len(alpn_valor)) + alpn_valor
    exts += struct.pack(">HH", 0x002B, 0)
    corpo = (
        b"\x02" + b"\x00\x00\x00"
        + struct.pack(">H", 0x0303)
        + bytes(32)
        + b"\x00"
        + struct.pack(">H", 0x1301)
        + b"\x00"
        + struct.pack(">H", len(exts)) + exts
    )
    return struct.pack(">BHH", 22, 0x0303, len(corpo)) + corpo


class TestFingerprints(_BaseTest):
    def test_jarm_fingerprint_compute_sem_autorizacao(self):
        res = m.techint_jarm_fingerprint_compute("example.com", alvo_autorizado=False)
        self.assertFalse(res["ok"])
        self.assertIn("alvo_autorizado", res["error"])

    def test_jarm_fingerprint_compare_conhecido(self):
        jarm = "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"
        res = m.techint_jarm_fingerprint_compare(jarm)
        self.assertTrue(res["ok"])
        self.assertTrue(res["conhecido"])
        self.assertIn("Cobalt Strike", res["rotulo"])

    def test_jarm_fingerprint_compare_desconhecido(self):
        res = m.techint_jarm_fingerprint_compare("f" * 62)
        self.assertTrue(res["ok"])
        self.assertFalse(res["conhecido"])
        self.assertIsNone(res["rotulo"])

    def test_jarm_clienthello_parse_roundtrip(self):
        registro = m._jarm_clienthello("example.com", m._JARM_PROBES[0])
        self.assertEqual(registro[0], 22)
        res = m.techint_tls_clienthello_parse(registro)
        self.assertTrue(res["ok"])
        self.assertEqual(res["versao_tls"], "0x0303")
        self.assertGreater(res["total_cifras"], 0)
        self.assertEqual(res["sni"], "example.com")

    def test_jarm_parse_serverhello(self):
        corpo = _serverhello_bytes()[5:]
        parsed = m._jarm_parse_serverhello(corpo)
        self.assertEqual(parsed["versao"], 0x0303)
        self.assertEqual(parsed["cifra"], 0x1301)
        self.assertEqual([e["tipo"] for e in parsed["extensoes"]], [0x0010, 0x002B])

    def test_ja4_lookup_database(self):
        ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        csv = "JA4,Application,Confidence\n" + ja4 + ",Chrome,High\n"
        self.stub({"raw.githubusercontent.com": csv})
        res = m.techint_ja4_lookup_database(ja4)
        self.assertTrue(res["ok"])
        self.assertEqual(res["aplicacao"], "Chrome")
        self.assertEqual(res["confianca"], "High")

    def test_ja4_lookup_database_nao_encontrado(self):
        ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        csv = "JA4,Application,Confidence\nt13d1516h2_000000000000_000000000000,Firefox,High\n"
        self.stub({"raw.githubusercontent.com": csv})
        res = m.techint_ja4_lookup_database(ja4)
        self.assertTrue(res["ok"])
        self.assertIsNone(res["aplicacao"])

    def test_ja4h_fingerprint(self):
        res = m.techint_ja4h_fingerprint(
            "GET",
            {"Host": "x", "Accept": "text/html", "Accept-Language": "pt-BR"},
            {"session": "1"},
            "pt-BR",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["ja4h"], "f7b3b54e2208")
        self.assertEqual(res["metodo"], "GET")
        self.assertEqual(res["versao_http"], "11")

    def test_ja4h_metodo_invalido(self):
        with self.assertRaises(ValidationError):
            m.techint_ja4h_fingerprint("BREW", {"Host": "x"})

    def test_ja4s_fingerprint(self):
        res = m.techint_ja4s_fingerprint(_serverhello_bytes())
        self.assertTrue(res["ok"])
        self.assertEqual(res["versao_tls"], "0x0303")
        self.assertEqual(res["cifra"], "0x1301")
        self.assertEqual(res["extensoes"], ["0x0010", "0x002b"])
        self.assertEqual(res["alpn"], "h2")
        self.assertEqual(len(res["ja4s"]), 12)

    def test_ja4s_fingerprint_hex(self):
        res = m.techint_ja4s_fingerprint(_serverhello_bytes().hex())
        self.assertTrue(res["ok"])
        self.assertEqual(res["cifra"], "0x1301")

    def test_tls_clienthello_parse_curto(self):
        with self.assertRaises(ValidationError):
            m.techint_tls_clienthello_parse(b"\x16\x03")

    def test_tls_cipher_suite_rank(self):
        res = m.techint_tls_cipher_suite_rank(["0x1301", "0x000a", "0x0005"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 3)
        por_cifra = {r["cifra"]: r["forca"] for r in res["ranking"]}
        self.assertEqual(por_cifra["0x1301"], "forte")
        self.assertGreaterEqual(res["obsoletas"], 1)

    def test_cert_sct_verify_sem_sct(self):
        der = b"\x30\x03\x02\x01\x05"
        pem = ("-----BEGIN CERTIFICATE-----\n"
               + base64.b64encode(der).decode() + "\n"
               + "-----END CERTIFICATE-----\n")
        res = m.techint_cert_sct_verify(pem)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 0)
        self.assertEqual(res["scts"], [])

    def test_cert_sct_verify_pem_invalido(self):
        with self.assertRaises(ValidationError):
            m.techint_cert_sct_verify("não é um PEM")

    def test_file_signature_identify_png(self):
        res = m.techint_file_signature_identify(bytes.fromhex("89504E470D0A1A0A"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["tipo"], "PNG")
        self.assertEqual(res["extensao_sugerida"], "png")

    def test_file_signature_identify_hex(self):
        res = m.techint_file_signature_identify("89504E470D0A1A0A")
        self.assertTrue(res["ok"])
        self.assertEqual(res["tipo"], "PNG")

    def test_file_signature_identify_desconhecido(self):
        res = m.techint_file_signature_identify(b"\x00\x01\x02\x03")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["tipo"])

    def test_file_extension_mismatch(self):
        res = m.techint_file_extension_mismatch("foto.jpg", bytes.fromhex("89504E470D0A1A0A"))
        self.assertTrue(res["ok"])
        self.assertFalse(res["confere"])
        self.assertEqual(res["tipo_real"], "PNG")

    def test_file_extension_mismatch_confere(self):
        res = m.techint_file_extension_mismatch("foto.png", bytes.fromhex("89504E470D0A1A0A"))
        self.assertTrue(res["ok"])
        self.assertTrue(res["confere"])

    def test_hash_format_detect_md5(self):
        res = m.techint_hash_format_detect("d41d8cd98f00b204e9800998ecf8427e")
        self.assertTrue(res["ok"])
        self.assertEqual(res["algoritmo"], "md5")
        self.assertEqual(res["tamanho_bits"], 128)

    def test_hash_format_detect_bcrypt(self):
        res = m.techint_hash_format_detect("$2b$12$abcdefghijklmnopqrstuu1234567890abcdefghijklmnopqrstu")
        self.assertTrue(res["ok"])
        self.assertEqual(res["algoritmo"], "bcrypt")


class TestInfraSbom(_BaseTest):
    def test_peeringdb_ix_search(self):
        self.stub({"peeringdb.com": json.dumps({"data": [{
            "name": "IX.br São Paulo", "name_long": "IX.br SP", "city": "São Paulo",
            "country": "BR", "net_count": 100, "website": "https://example.com", "id": 1}]})})
        res = m.techint_peeringdb_ix_search(nome="IX.br")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["ixs"][0]["ix"], "IX.br São Paulo")
        self.assertEqual(res["ixs"][0]["cidade"], "São Paulo")

    def test_peeringdb_network_search(self):
        self.stub({"peeringdb.com": json.dumps({"data": [{
            "name": "Rede Teste", "asn": 12345, "ix_count": 3,
            "info_traffic": "1 Tbps", "website": "https://example.com", "id": 2}]})})
        res = m.techint_peeringdb_network_search(asn=12345)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["redes"][0]["asn"], 12345)

    def test_peeringdb_network_sem_filtro(self):
        with self.assertRaises(ValidationError):
            m.techint_peeringdb_network_search()

    def test_wappalyzer_technology_lookup(self):
        self.stub({"raw.githubusercontent.com": json.dumps({
            "wordpress": {"name": "WordPress", "cats": [1],
                          "website": "https://wordpress.org", "implies": [],
                          "description": "CMS"}})})
        res = m.techint_wappalyzer_technology_lookup("WordPress")
        self.assertTrue(res["ok"])
        self.assertEqual(res["tecnologia"], "WordPress")
        self.assertEqual(res["site"], "https://wordpress.org")

    def test_wappalyzer_technology_detect(self):
        res = m.techint_wappalyzer_technology_detect(
            {"Server": "nginx", "X-Powered-By": "PHP/8.1"},
            "<html>wp-content/themes/twentytwenty</html>",
        )
        self.assertTrue(res["ok"])
        nomes = [t["tecnologia"] for t in res["tecnologias"]]
        self.assertIn("WordPress", nomes)
        self.assertIn("nginx", nomes)
        self.assertIn("PHP", nomes)

    def test_http_archive_technology_trend(self):
        res = m.techint_http_archive_technology_trend("WordPress")
        self.assertFalse(res["ok"])
        self.assertIn("consulta_sql", res)
        self.assertIn("WordPress", res["consulta_sql"])

    def test_sbom_package_inventory(self):
        sbom = {"components": [
            {"name": "requests", "version": "2.31.0", "type": "library",
             "licenses": [{"license": {"id": "Apache-2.0"}}],
             "hashes": [{"alg": "SHA-256", "content": "abc"}],
             "purl": "pkg:pypi/requests@2.31.0"},
            {"name": "semver", "version": None, "type": "library",
             "licenses": [], "hashes": [], "purl": None}]}
        res = m.techint_sbom_package_inventory(sbom)
        self.assertTrue(res["ok"])
        self.assertEqual(res["formato"], "CycloneDX")
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["sem_versao"], 1)
        self.assertEqual(res["sem_licenca"], 1)
        self.assertEqual(res["pacotes"][0]["licencas"], ["Apache-2.0"])

    def test_sbom_package_inventory_spdx(self):
        sbom = {"packages": [
            {"name": "requests", "versionInfo": "2.31.0",
             "licenseConcluded": "Apache-2.0", "checksums": [],
             "externalRefs": [{"referenceType": "purl",
                               "referenceLocator": "pkg:pypi/requests@2.31.0"}]}]}
        res = m.techint_sbom_package_inventory(sbom)
        self.assertTrue(res["ok"])
        self.assertEqual(res["formato"], "SPDX")
        self.assertEqual(res["total"], 1)

    def test_sbom_vuln_correlate(self):
        sbom = {"components": [
            {"name": "requests", "version": "2.31.0", "type": "library",
             "licenses": [], "hashes": [], "purl": "pkg:pypi/requests@2.31.0"},
            {"name": "local", "version": "1.0", "type": "library",
             "licenses": [], "hashes": [], "purl": None}]}
        self.stub({"api.deps.dev": json.dumps({
            "advisories": [{"id": "GHSA-xxx", "title": "t", "severity": "HIGH"}]})})
        res = m.techint_sbom_vuln_correlate(sbom)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_pacotes"], 2)
        self.assertEqual(res["total_vulns"], 1)
        self.assertTrue(res["pacotes"][0]["verificado"])
        self.assertFalse(res["pacotes"][1]["verificado"])

    def test_license_inventory_scan_package_lock(self):
        lock = json.dumps({"dependencies": {
            "express": {"version": "4.18.0", "license": "MIT"},
            "lodash": {"version": "4.17.21"}}})
        res = m.techint_license_inventory_scan(lock)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["sem_licenca"], 1)
        self.assertEqual(res["pacotes"][0]["licenca"], "MIT")

    def test_license_inventory_scan_cargo(self):
        lock = '[[package]]\nname = "serde"\nversion = "1.0.0"\n\n[[package]]\nname = "tokio"\nversion = "1.0.0"\n'
        res = m.techint_license_inventory_scan(lock)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["pacotes"][0]["pacote"], "serde")

    def test_license_inventory_scan_gomod(self):
        lock = ("module example.com/x\n\ngo 1.21\n\nrequire (\n"
                "\tgithub.com/foo/bar v1.2.3\n)\n")
        res = m.techint_license_inventory_scan(lock)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["pacotes"][0]["pacote"], "github.com/foo/bar")

    def test_supply_chain_risk_score(self):
        self.stub({
            "versions/2.31.0": json.dumps({
                "advisories": [{"id": "GHSA-1", "title": "t", "severity": "HIGH"}],
                "licenses": ["MIT"]}),
            "api.deps.dev": json.dumps({
                "versionKey": {"version": "2.31.0"},
                "versions": [
                    {"versionKey": {"version": "2.31.0"},
                     "publishedAt": "2020-01-01T00:00:00Z", "licenses": ["MIT"]},
                    {"versionKey": {"version": "2.30.0"},
                     "publishedAt": "2020-06-01T00:00:00Z", "licenses": ["MIT"]}]}),
        })
        res = m.techint_supply_chain_risk_score("pypi", "requests", "2.31.0")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_advisories"], 1)
        self.assertEqual(res["score"], 40)
        self.assertEqual(res["nivel_risco"], "medio")

    def test_technology_fingerprint_cluster(self):
        fps = [
            {"host": "a.example.com", "jarm": "abc", "headers": {"Server": "nginx"}},
            {"host": "b.example.com", "jarm": "abc", "headers": {"Server": "nginx"}},
            {"host": "c.example.com", "jarm": "xyz"},
        ]
        res = m.techint_technology_fingerprint_cluster(fps)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_clusters"], 2)
        self.assertEqual(res["total_hosts"], 3)
        self.assertEqual(res["clusters"][0]["total_hosts"], 2)

    def test_technology_fingerprint_cluster_sem_assinatura(self):
        with self.assertRaises(ValidationError):
            m.techint_technology_fingerprint_cluster([{"host": "a.example.com"}])

    def test_sources(self):
        self.assertEqual(len(m.SOURCES), 27)
        self.assertIn("cve_org", m.SOURCES)
        self.assertIn("deps_dev", m.SOURCES)
        for nome, fonte in m.SOURCES.items():
            self.assertTrue(fonte["name"])
            self.assertIn("functions", fonte)


if __name__ == "__main__":
    unittest.main()
