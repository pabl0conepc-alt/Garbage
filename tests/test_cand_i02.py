"""Testes do lote I02 (grupo I): nuvem, containers, código e SBOM.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede:
todos os módulos do lote são offline (só parse de relatórios e arquivos
exportados fornecidos pelo operador).
"""

import base64
import hashlib
import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import code_iac_audit_cand_i1 as m1
from garbage_intel.modules import iac_code_audit_cand_i1 as m2


def j(value):
    """Serializa uma fixture para JSON."""
    return json.dumps(value)


NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Módulo 1: importadores de scanners


class CheckovTest(unittest.TestCase):
    def test_failed_check_normalizado(self):
        data = {"results": {"failed_checks": [
            {"check_id": "CKV_AWS_20", "check_name": "S3 público",
             "file_path": "main.tf", "file_line_range": [1, 5],
             "resource": "aws_s3_bucket.x", "severity": "CRITICAL",
             "check_type": "terraform"}],
            "passed_checks": [{"check_id": "CKV_AWS_21"}]},
            "summary": {"passed": 1, "failed": 1}}
        out = m1.import_checkov_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["by_severity"]["critical"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "CKV_AWS_20")
        self.assertEqual(out["findings"][0]["resource"], "aws_s3_bucket.x")
        self.assertEqual(out["findings"][0]["line"], 1)
        self.assertEqual(out["passed"], 1)

    def test_json_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_checkov_results("{não json")

    def test_sem_failed_checks(self):
        out = m1.import_checkov_results({"results": {"failed_checks": []}})
        self.assertEqual(out["total"], 0)


class TfsecTest(unittest.TestCase):
    def test_resultado_normalizado(self):
        data = {"results": [
            {"rule_id": "AWS001", "rule_description": "S3 sem criptografia",
             "severity": "CRITICAL", "resource": "aws_s3_bucket.x",
             "location": {"filename": "main.tf", "start_line": 3}}]}
        out = m1.import_tfsec_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "critical")
        self.assertEqual(out["findings"][0]["file"], "main.tf")
        self.assertEqual(out["findings"][0]["line"], 3)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_tfsec_results(["não", "é", "dict"])


class TerrascanTest(unittest.TestCase):
    def test_violacao_normalizada(self):
        data = {"results": {"violations": [
            {"rule_id": "r1", "rule_name": "Bucket público", "severity": "HIGH",
             "file": "main.tf", "line": 2, "resource_name": "aws_s3_bucket.x",
             "resource_type": "aws_s3_bucket"}]}}
        out = m1.import_terrascan_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["resource"], "aws_s3_bucket.x")

    def test_sem_violacoes(self):
        self.assertEqual(m1.import_terrascan_results({"results": {}})["total"], 0)


class KicsTest(unittest.TestCase):
    def test_query_com_arquivos(self):
        data = {"queries": [
            {"query_id": "q1", "query_name": "Sem criptografia",
             "severity": "HIGH", "category": "Encryption",
             "files": [{"file_name": "main.tf", "line": 3, "issue_type": "Missing"}]}]}
        out = m1.import_kics_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["file"], "main.tf")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_kics_results(42)


class TrivyConfigTest(unittest.TestCase):
    def test_misconfig_normalizada(self):
        data = {"ArtifactName": "main.tf", "Results": [
            {"Target": "main.tf", "Misconfigurations": [
                {"ID": "AVD-AWS-001", "Title": "Sem criptografia",
                 "Severity": "HIGH", "Message": "m",
                 "Cause": {"Resource": "aws_s3_bucket.x", "Provider": "AWS"}}]}]}
        out = m1.import_trivy_config_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["artifact"], "main.tf")

    def test_sem_resultados(self):
        self.assertEqual(m1.import_trivy_config_results({"Results": []})["total"], 0)


class SentinelTest(unittest.TestCase):
    def test_politica_reprovada_e_aprovada(self):
        data = {"policies": [
            {"name": "p1", "result": False,
             "violations": [{"rule": "r1", "message": "violou", "severity": "high"}]},
            {"name": "p2", "result": True}]}
        out = m1.import_sentinel_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["passed"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_politica_sem_violacoes_detalhadas(self):
        out = m1.import_sentinel_results({"policies": [{"name": "p", "result": False}]})
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "p")


class TrivyFsTest(unittest.TestCase):
    def test_vuln_com_cvss(self):
        data = {"Results": [
            {"Target": "app/", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2021-1234", "PkgName": "openssl",
                 "InstalledVersion": "1.1.1", "FixedVersion": "1.1.2",
                 "CVSS": {"nvd": {"V3Score": 9.8}}}]}]}
        out = m1.import_trivy_fs_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "critical")
        self.assertEqual(out["findings"][0]["package"], "openssl")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_trivy_fs_results("não json")


class SnykTest(unittest.TestCase):
    def test_vuln_com_severidade(self):
        data = {"vulnerabilities": [
            {"id": "SNYK-PY-1", "title": "XSS", "severity": "high",
             "packageName": "flask", "version": "2.0.0", "fixedIn": ["2.0.1"]}]}
        out = m1.import_snyk_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["package"], "flask")
        self.assertEqual(out["findings"][0]["extra"]["fixed_in"], ["2.0.1"])

    def test_severidade_derivada_do_cvss(self):
        data = {"vulnerabilities": [
            {"id": "SNYK-PY-2", "title": "RCE", "packageName": "x",
             "cvssDetails": {"cvssV3BaseScore": "9.8"}}]}
        out = m1.import_snyk_results(j(data))
        self.assertEqual(out["findings"][0]["severity"], "critical")


class DependabotTest(unittest.TestCase):
    def test_alerta_normalizado(self):
        data = [{"number": 1, "state": "open",
                 "dependency": {"package": {"name": "lodash", "ecosystem": "npm"},
                                "manifest_path": "package.json", "scope": "runtime"},
                 "security_advisory": {"severity": "high", "summary": "RCE",
                                       "cve_id": "CVE-2021-1"},
                 "security_vulnerability": {"vulnerable_version_range": "< 4.17.21",
                                            "first_patched_version": "4.17.21"}}]
        out = m1.import_dependabot_alerts(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "CVE-2021-1")
        self.assertEqual(out["findings"][0]["package"], "lodash")
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_lista_vazia(self):
        self.assertEqual(m1.import_dependabot_alerts([])["total"], 0)


class RenovateTest(unittest.TestCase):
    def test_desatualizadas(self):
        data = [
            {"depName": "requests", "currentVersion": "2.28.0",
             "newVersion": "3.0.0", "updateType": "major", "packageFile": "req.txt"},
            {"depName": "flask", "currentVersion": "2.0.0",
             "newVersion": "2.0.0", "updateType": "minor"}]
        out = m1.import_renovate_reports(j(data))
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["findings"][0]["severity"], "medium")
        self.assertTrue(out["findings"][0]["extra"]["outdated"])
        self.assertEqual(out["findings"][1]["severity"], "info")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_renovate_reports(42)


class OsvTest(unittest.TestCase):
    def test_vuln_com_database_specific(self):
        data = {"results": [{"packages": [
            {"package": {"name": "requests", "version": "2.28.0", "ecosystem": "PyPI"},
             "vulnerabilities": [
                 {"id": "GHSA-xxxx", "summary": "s",
                  "database_specific": {"severity": "HIGH"}}]}]}]}
        out = m1.import_osv_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["package"], "requests")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_osv_results(["não", "dict"])


class SonarQubeTest(unittest.TestCase):
    def test_blocker_vira_critical(self):
        data = {"issues": [
            {"key": "k1", "rule": "java:S123", "severity": "BLOCKER",
             "type": "BUG", "component": {"path": "A.java"}, "line": 1,
             "message": "bug", "status": "OPEN"}]}
        out = m1.import_sonarqube_issues(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "critical")
        self.assertEqual(out["findings"][0]["file"], "A.java")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_sonarqube_issues(42)


class GithubSecretScanningTest(unittest.TestCase):
    def test_alerta_sem_devolver_segredo(self):
        data = [{"number": 1, "state": "open", "secret_type": "github_personal_access_token",
                 "secret_type_display_name": "GitHub Personal Access Token",
                 "validity": "active", "secret": "ghp_abc123segredo",
                 "locations": [{"details": {"path": "a.py", "start_line": 1}}]}]
        out = m1.import_github_secret_scanning(j(data))
        self.assertEqual(out["total"], 1)
        self.assertNotIn("ghp_abc123segredo", j(out))
        self.assertEqual(out["findings"][0]["extra"]["secret_hash"],
                         hashlib.sha256(b"ghp_abc123segredo").hexdigest())

    def test_lista_vazia(self):
        self.assertEqual(m1.import_github_secret_scanning([])["total"], 0)


class PylintTest(unittest.TestCase):
    def test_json(self):
        data = [{"type": "error", "module": "m", "obj": "", "line": 1,
                 "column": 0, "path": "a.py", "symbol": "s",
                 "message": "m", "message-id": "E0001"}]
        out = m1.import_pylint_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_texto(self):
        text = "app.py:10:4: E1101 (no-member): Module has no member\n"
        out = m1.import_pylint_results(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["file"], "app.py")
        self.assertEqual(out["findings"][0]["line"], 10)

    def test_json_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_pylint_results('{"a": ')


class RuffTest(unittest.TestCase):
    def test_codigo_seguranca_alto(self):
        data = [{"code": "S101", "filename": "a.py",
                 "location": {"row": 2, "column": 1},
                 "message": "uso de assert", "url": "https://x"}]
        out = m1.import_ruff_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_lista_vazia(self):
        self.assertEqual(m1.import_ruff_results([])["total"], 0)


class MypyTest(unittest.TestCase):
    def test_texto(self):
        text = "a.py:12: error: Incompatible types [assignment]\n"
        out = m1.import_mypy_results(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["rule_id"], "assignment")

    def test_linha_sem_match_ignorada(self):
        self.assertEqual(m1.import_mypy_results("Success: no issues found\n")["total"], 0)


class ClippyTest(unittest.TestCase):
    def test_jsonl(self):
        line = j({"reason": "compiler-message",
                  "message": {"level": "warning", "message": "lint msg",
                              "spans": [{"file_name": "src/main.rs", "line_start": 5,
                                         "column_start": 3, "is_primary": True}],
                              "code": {"code": "clippy::unwrap_used", "explanation": ""}}})
        other = j({"reason": "build-script-executed", "package_id": "x"})
        out = m1.import_clippy_results(line + "\n" + other)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "medium")
        self.assertEqual(out["findings"][0]["file"], "src/main.rs")

    def test_jsonl_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_clippy_results("{não json\n")


class GolangciTest(unittest.TestCase):
    def test_issue(self):
        data = {"Issues": [
            {"FromLinter": "govet", "Text": "vet error", "Severity": "error",
             "Pos": {"Filename": "a.go", "Line": 7, "Column": 2}}]}
        out = m1.import_golangci_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["file"], "a.go")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_golangci_results([])


class RubocopTest(unittest.TestCase):
    def test_ofensa(self):
        data = {"files": [{"path": "a.rb", "offenses": [
            {"severity": "error", "message": "m", "cop_name": "Lint/X",
             "location": {"start_line": 1, "start_column": 1}}]}],
            "summary": {"offense_count": 1}}
        out = m1.import_rubocop_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["offense_count"], 1)

    def test_sem_ofensas(self):
        self.assertEqual(m1.import_rubocop_results({"files": []})["total"], 0)


class BrakemanTest(unittest.TestCase):
    def test_warning_confianca_alta(self):
        data = {"warnings": [
            {"warning_type": "SQL Injection", "warning_code": 0,
             "message": "m", "file": "a.rb", "line": 3, "confidence": "High"}]}
        out = m1.import_brakeman_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_brakeman_results(42)


class SpotbugsTest(unittest.TestCase):
    def test_bug_instance(self):
        xml = """<BugCollection><BugInstance type="SQL_INJECTION" priority="1"
          category="SECURITY" rank="5">
          <Class classname="com.x.Foo"/><Method name="bar"/>
          <SourceLine classname="com.x.Foo" start="12" end="12" sourcepath="Foo.java"/>
          <LongMessage>injeção SQL</LongMessage></BugInstance></BugCollection>"""
        out = m1.import_spotbugs_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["resource"], "com.x.Foo")
        self.assertEqual(out["findings"][0]["line"], 12)

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_spotbugs_results("<BugCollection><unclosed")


class PmdTest(unittest.TestCase):
    def test_violacao_prioridade_1(self):
        xml = """<pmd><file name="A.java"><violation beginline="3" endline="3"
          rule="Rule" ruleset="Set" priority="1">mensagem</violation>
          </file></pmd>"""
        out = m1.import_pmd_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["file"], "A.java")

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_pmd_results("não é xml")


class DetektTest(unittest.TestCase):
    def test_erro(self):
        xml = """<checkstyle><file name="A.kt"><error line="2" column="1"
          severity="error" message="msg" source="detekt.rule"/>
          </file></checkstyle>"""
        out = m1.import_detekt_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["line"], 2)

    def test_sem_erros(self):
        self.assertEqual(m1.import_detekt_results("<checkstyle/>")["total"], 0)


class PhpstanTest(unittest.TestCase):
    def test_erros_por_arquivo(self):
        data = {"files": {"a.php": {"errors": [
            {"message": "m", "line": 2, "identifier": "x"}]}},
            "totals": {"errors": 1}}
        out = m1.import_phpstan_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "medium")
        self.assertEqual(out["errors"], 1)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_phpstan_results([])


class PsalmTest(unittest.TestCase):
    def test_issue_erro(self):
        data = [{"severity": "error", "line_from": 1, "type": "UndefinedVariable",
                 "message": "m", "file_path": "a.php", "shortcode": 1}]
        out = m1.import_psalm_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["file"], "a.php")

    def test_lista_vazia(self):
        self.assertEqual(m1.import_psalm_results([])["total"], 0)


class SwiftlintTest(unittest.TestCase):
    def test_erro(self):
        data = [{"rule_id": "force_cast", "reason": "r", "file": "a.swift",
                 "severity": "Error", "line": 4}]
        out = m1.import_swiftlint_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_warning(self):
        data = [{"rule_id": "r", "reason": "r", "file": "a.swift",
                 "severity": "Warning", "line": 1}]
        self.assertEqual(m1.import_swiftlint_results(j(data))["findings"][0]["severity"], "medium")


class CoverityTest(unittest.TestCase):
    def test_issue(self):
        data = {"issues": [{"checker": "CHECK", "cid": 1, "component": "c",
                            "file": "a.c", "line": 2, "severity": "High",
                            "mainEventDescription": "m"}]}
        out = m1.import_coverity_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["resource"], "c")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_coverity_results([])


class FortifyTest(unittest.TestCase):
    def test_vulnerabilidade_severidade_5(self):
        xml = """<FVDL><Vulnerabilities><Vulnerability>
          <ClassInfo><ClassID>1</ClassID><Kingdom>Input Validation</Kingdom>
          <Type>SQL Injection</Type><Subtype>Database</Subtype></ClassInfo>
          <InstanceInfo><InstanceID>i1</InstanceID>
          <InstanceSeverity>5.0</InstanceSeverity><Confidence>5</Confidence></InstanceInfo>
          <AnalysisInfo><Unified><Context>
          <FunctionDeclarationSourceLocation path="a.java" line="9"/>
          <Function name="foo"/></Context></Unified></AnalysisInfo>
          </Vulnerability></Vulnerabilities></FVDL>"""
        out = m1.import_fortify_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "critical")
        self.assertEqual(out["findings"][0]["file"], "a.java")
        self.assertEqual(out["findings"][0]["line"], 9)

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_fortify_results("<FVDL><unclosed")


class VeracodeTest(unittest.TestCase):
    def test_flaw(self):
        xml = """<veracode><detailedreport><severity level="5"><category>
          <cwe><staticflaws><flaw severity="5" categoryname="SQL Injection"
          cweid="89" module="app" sourcefile="x.java"
          sourcefilepath="src/x.java" line="10"/>
          </staticflaws></cwe></category></severity></detailedreport></veracode>"""
        out = m1.import_veracode_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "critical")
        self.assertEqual(out["findings"][0]["rule_id"], "89")

    def test_sem_flaws(self):
        self.assertEqual(m1.import_veracode_results("<veracode/>")["total"], 0)


class CheckmarxTest(unittest.TestCase):
    def test_resultado(self):
        xml = """<CxXMLResults><Query id="1" name="SQL_Injection" cweId="89"
          severity="High"><Result NodeId="1" FileName="a.php" Line="5"
          Column="3" Status="New"/></Query></CxXMLResults>"""
        out = m1.import_checkmarx_results(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["findings"][0]["file"], "a.php")
        self.assertEqual(out["findings"][0]["line"], 5)

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_checkmarx_results("<CxXMLResults><unclosed")


class DependencyConfusionTest(unittest.TestCase):
    def test_publica_maior(self):
        manifests = [{"name": "interno-pkg", "version": "1.0.0", "ecosystem": "npm"}]
        public = {"interno-pkg": "2.0.0"}
        out = m1.detect_dependency_confusion(manifests, public)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertEqual(out["checked"], 1)

    def test_publica_menor_ok(self):
        out = m1.detect_dependency_confusion(
            [{"name": "pkg", "version": "2.0.0"}], {"pkg": "1.0.0"})
        self.assertEqual(out["total"], 0)

    def test_manifests_invalidos(self):
        with self.assertRaises(ValidationError):
            m1.detect_dependency_confusion(42, {})


class TyposquatTest(unittest.TestCase):
    def test_nome_proximo(self):
        out = m1.detect_typosquat_packages(
            [{"name": "reqests"}, {"name": "numpy"}])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["package"], "reqests")
        self.assertEqual(out["findings"][0]["extra"]["popular"], "requests")

    def test_nome_exato_ok(self):
        self.assertEqual(m1.detect_typosquat_packages([{"name": "requests"}])["total"], 0)

    def test_popular_invalido(self):
        with self.assertRaises(ValidationError):
            m1.detect_typosquat_packages([{"name": "x"}], popular=42)


class GitHistorySecretsTest(unittest.TestCase):
    def test_segredo_no_diff(self):
        commits = [{"sha": "abc123", "author": "a", "message": "add config",
                    "diff": "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"}]
        out = m1.audit_git_history_secrets(j(commits))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["extra"]["commit"], "abc123")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", j(out))

    def test_sem_segredos(self):
        commits = [{"sha": "abc", "message": "docs", "diff": "readme"}]
        self.assertEqual(m1.audit_git_history_secrets(j(commits))["total"], 0)


class GitleaksTest(unittest.TestCase):
    def test_achado_com_hash(self):
        data = [{"Description": "AWS key", "StartLine": 1, "File": "a.py",
                 "Secret": "AKIAIOSFODNN7EXAMPLE", "Commit": "abc",
                 "RuleID": "aws-access-key", "Entropy": 4.5}]
        out = m1.import_gitleaks_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", j(out))
        self.assertEqual(out["findings"][0]["extra"]["secret_hash"],
                         hashlib.sha256(b"AKIAIOSFODNN7EXAMPLE").hexdigest())

    def test_json_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_gitleaks_results("{ruim")


class TrufflehogTest(unittest.TestCase):
    def test_jsonl_verificado(self):
        raw = base64.b64encode(b"meu-segredo-123").decode()
        line = j({"DetectorName": "AWS", "DetectorType": 17, "Verified": True,
                  "RawV2": raw, "SourceType": "Filesystem",
                  "SourceMetadata": {"Data": {"Filesystem": {"file": "a.py"}}}})
        out = m1.import_trufflehog_results(line)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertNotIn("meu-segredo-123", j(out))
        self.assertEqual(out["findings"][0]["file"], "a.py")

    def test_jsonl_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_trufflehog_results("{ruim\n")


class DetectSecretsTest(unittest.TestCase):
    def test_resultados_por_arquivo(self):
        data = {"version": "1.4.0", "results": {
            "a.py": [{"type": "Secret Keyword", "filename": "a.py",
                      "hashed_secret": "abc", "is_verified": False,
                      "line_number": 3}]}}
        out = m1.import_detect_secrets_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["line"], 3)
        self.assertEqual(out["version"], "1.4.0")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m1.import_detect_secrets_results([])


# ---------------------------------------------------------------------------
# Módulo 2: auditoria de IaC e segredos


class TerraformStateTest(unittest.TestCase):
    def test_atributo_sensivel(self):
        state = {"terraform_version": "1.5.0", "serial": 1,
                 "resources": [{"type": "aws_db_instance", "name": "db",
                                "instances": [{"attributes": {"password": "hunter2",
                                                              "username": "admin"}}]}],
                 "outputs": {"db_password": {"value": "hunter2", "sensitive": False}}}
        out = m2.audit_terraform_state(j(state))
        self.assertEqual(out["total"], 2)
        self.assertNotIn("hunter2", j(out))
        self.assertEqual(out["findings"][0]["extra"]["value_hash"],
                         hashlib.sha256(b"hunter2").hexdigest())

    def test_estado_vazio(self):
        self.assertEqual(m2.audit_terraform_state({"resources": []})["total"], 0)

    def test_json_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_terraform_state("{ruim")


class TerraformLockTest(unittest.TestCase):
    def test_provider_sem_hashes(self):
        text = ('provider "registry.terraform.io/hashicorp/aws" {\n'
                '  version = "5.0.0"\n}\n')
        out = m2.audit_terraform_lock(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["providers_checked"], 1)

    def test_provider_com_hashes_ok(self):
        text = ('provider "registry.terraform.io/hashicorp/aws" {\n'
                '  version = "5.0.0"\n  hashes = [\n    "h1:abc",\n  ]\n}\n')
        self.assertEqual(m2.audit_terraform_lock(text)["total"], 0)


class BicepTest(unittest.TestCase):
    def test_output_sensivel(self):
        text = "output dbPassword string = 'hunter2'\n"
        out = m2.audit_bicep_templates(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_param_sem_secure(self):
        text = "param dbPassword string\n"
        out = m2.audit_bicep_templates(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "unsecured_param")

    def test_param_com_secure_ok(self):
        text = "@secure()\nparam dbPassword string\n"
        self.assertEqual(m2.audit_bicep_templates(text)["total"], 0)


class ArmTemplateTest(unittest.TestCase):
    def test_default_sensivel(self):
        data = {"parameters": {
            "dbPassword": {"type": "string", "defaultValue": "hunter2"},
            "apiKey": {"type": "secureString"}}}
        out = m2.audit_arm_templates(j(data))
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))
        self.assertEqual(out["findings"][0]["rule_id"], "secret_default_value")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_arm_templates([])


class CrossplaneTest(unittest.TestCase):
    def test_credencial_embutida(self):
        text = ("apiVersion: aws.upbound.io/v1beta1\nkind: Composition\n"
                "spec:\n  connectionDetails:\n    password: hunter2\n")
        out = m2.audit_crossplane_compositions(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_sem_credenciais(self):
        self.assertEqual(m2.audit_crossplane_compositions("kind: Composition\n")["total"], 0)


class OpentofuStateTest(unittest.TestCase):
    def test_orfao_com_managed(self):
        state = {"resources": [{"type": "aws_s3_bucket", "name": "b", "instances": []}]}
        out = m2.audit_opentofu_state(j(state), managed=["aws_s3_bucket.outro"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "orphan_resource")

    def test_tainted_sem_managed(self):
        state = {"resources": [{"type": "aws_s3_bucket", "name": "b",
                                "instances": [{"status": "tainted"}]}]}
        out = m2.audit_opentofu_state(j(state))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "tainted_instance")

    def test_managed_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_opentofu_state({"resources": []}, managed="não-lista")


class PackerTest(unittest.TestCase):
    def test_variavel_com_default(self):
        text = ('variable "db_password" {\n  type = string\n'
                '  default = "hunter2"\n}\n')
        out = m2.audit_packer_templates(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_sem_credenciais(self):
        self.assertEqual(m2.audit_packer_templates('variable "ami" {}\n')["total"], 0)


class VagrantTest(unittest.TestCase):
    def test_box_url_http(self):
        text = 'config.vm.box_url = "http://example.com/box.box"\n'
        out = m2.audit_vagrantfiles(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "insecure_box_url")

    def test_box_confiavel_com_versao_ok(self):
        text = ('config.vm.box = "ubuntu/focal64"\n'
                'config.vm.box_version = "20240101"\n')
        out = m2.audit_vagrantfiles(text, trusted_boxes=["ubuntu/focal64"])
        self.assertEqual(out["total"], 0)

    def test_trusted_boxes_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_vagrantfiles("x", trusted_boxes="não-lista")


class ChefTest(unittest.TestCase):
    def test_atributo_com_senha(self):
        text = "default['app']['password'] = 'hunter2'\n"
        out = m2.audit_chef_cookbooks(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_atributo_comum_ok(self):
        self.assertEqual(m2.audit_chef_cookbooks("default['app']['port'] = '8080'\n")["total"], 0)


class PuppetTest(unittest.TestCase):
    def test_senha_texto_claro(self):
        text = "user { 'app': password => 'hunter2' }\n"
        out = m2.audit_puppet_manifests(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_sensitive_ok(self):
        text = "user { 'app': password => Sensitive('hunter2') }\n"
        self.assertEqual(m2.audit_puppet_manifests(text)["total"], 0)


class SaltTest(unittest.TestCase):
    def test_segredo_texto_claro(self):
        text = "password: hunter2\n"
        out = m2.audit_salt_states(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_gpg_ok(self):
        text = "password: !gpg |\n  -----BEGIN PGP MESSAGE-----\n"
        self.assertEqual(m2.audit_salt_states(text)["total"], 0)


class HelmValuesTest(unittest.TestCase):
    def test_segredo_texto_claro(self):
        text = "replicaCount: 2\npassword: hunter2\n"
        out = m2.audit_helm_values(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_sem_segredos(self):
        self.assertEqual(m2.audit_helm_values("replicaCount: 2\n")["total"], 0)


class GitguardianTest(unittest.TestCase):
    def test_incidente(self):
        data = {"incidents": [
            {"detector_name": "AWS Access Key", "validity": "valid",
             "status": "triggered", "repository": "org/repo",
             "secret": "AKIAIOSFODNN7EXAMPLE",
             "occurrences": [{"filepath": "a.py", "line": 1}]}]}
        out = m2.import_gitguardian_results(j(data))
        self.assertEqual(out["total"], 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", j(out))
        self.assertEqual(out["findings"][0]["file"], "a.py")

    def test_json_invalido(self):
        with self.assertRaises(ValidationError):
            m2.import_gitguardian_results("{ruim")


class AwsKeysTest(unittest.TestCase):
    def test_access_key(self):
        out = m2.audit_aws_keys_in_repo({"config.py": "key = AKIAIOSFODNN7EXAMPLE\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", j(out))

    def test_sem_chaves(self):
        self.assertEqual(m2.audit_aws_keys_in_repo({"a.py": "x = 1\n"})["total"], 0)


class PrivateKeysTest(unittest.TestCase):
    def test_marcador_chave(self):
        out = m2.audit_private_keys_in_repo({"id_rsa": "-----BEGIN RSA PRIVATE KEY-----\nabc\n"})
        self.assertEqual(out["total"], 2)  # marcador + arquivo de chave
        self.assertNotIn("-----BEGIN RSA PRIVATE KEY-----", j(out))
        self.assertTrue(all(f["severity"] == "high" for f in out["findings"]))

    def test_sem_chaves(self):
        self.assertEqual(m2.audit_private_keys_in_repo({"a.py": "x = 1\n"})["total"], 0)


class JwtTest(unittest.TestCase):
    def _jwt(self):
        header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"sub":"1"}').decode().rstrip("=")
        return f"{header}.{payload}.assinatura123456"

    def test_jwt_valido(self):
        out = m2.audit_jwt_tokens_in_repo({"a.py": f"token = '{self._jwt()}'\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn(self._jwt(), j(out))
        self.assertEqual(out["findings"][0]["extra"]["alg"], "HS256")

    def test_texto_que_nao_e_jwt(self):
        self.assertEqual(m2.audit_jwt_tokens_in_repo({"a.py": "eyJxxx.eyJyyy.zzz\n"})["total"], 0)


class SlackTokensTest(unittest.TestCase):
    def test_token(self):
        out = m2.audit_slack_tokens_in_repo({"a.py": "t = 'xoxb-123456789012-abcdef'\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn("xoxb-123456789012-abcdef", j(out))

    def test_sem_tokens(self):
        self.assertEqual(m2.audit_slack_tokens_in_repo({"a.py": "x = 1\n"})["total"], 0)


class GithubTokensTest(unittest.TestCase):
    def test_pat(self):
        out = m2.audit_github_tokens_in_repo({"a.py": "t = 'ghp_abcdefghij1234567890'\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn("ghp_abcdefghij1234567890", j(out))

    def test_sem_tokens(self):
        self.assertEqual(m2.audit_github_tokens_in_repo({"a.py": "x = 1\n"})["total"], 0)


class DatabaseUrlsTest(unittest.TestCase):
    def test_postgres_com_credenciais(self):
        text = "url = 'postgres://admin:hunter2@db.local:5432/app'\n"
        out = m2.audit_database_urls_in_repo({"a.py": text})
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))
        self.assertEqual(out["findings"][0]["extra"]["host"], "db.local")

    def test_url_sem_credenciais_ok(self):
        text = "url = 'postgres://db.local:5432/app'\n"
        self.assertEqual(m2.audit_database_urls_in_repo({"a.py": text})["total"], 0)


class PasswordHashesTest(unittest.TestCase):
    def test_bcrypt(self):
        bcrypt = "$2b$12$" + "a" * 53
        out = m2.audit_password_hashes_in_repo({"a.txt": f"hash = {bcrypt}\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn(bcrypt, j(out))

    def test_sem_hashes(self):
        self.assertEqual(m2.audit_password_hashes_in_repo({"a.py": "x = 1\n"})["total"], 0)


class EnvFilesTest(unittest.TestCase):
    def test_env_com_senha(self):
        content = "APP_ENV=prod\nDB_PASSWORD=hunter2\n"
        out = m2.audit_env_files({".env": content})
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["env_files"], 1)
        self.assertIn("DB_PASSWORD", out["findings"][0]["extra"]["sensitive_variables"])
        self.assertNotIn("hunter2", j(out))

    def test_arquivo_comum_ignorado(self):
        self.assertEqual(m2.audit_env_files({"app.py": "DB_PASSWORD=x\n"})["total"], 0)


class K8sSecretsTest(unittest.TestCase):
    def test_secret_sem_criptografia(self):
        text = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\n"
                "stringData:\n  password: hunter2\n")
        out = m2.audit_kubernetes_secret_manifests(text)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertNotIn("hunter2", j(out))

    def test_sealed_secret_ok(self):
        text = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\n"
                "  annotations:\n    sealedsecrets.bitnami.com/managed: 'true'\n"
                "data:\n  password: aHVudGVyMg==\n")
        self.assertEqual(m2.audit_kubernetes_secret_manifests(text)["total"], 0)


class VaultTest(unittest.TestCase):
    def test_politica_ampla(self):
        data = {"policies": [{"name": "p", "rules": [
            {"path": "secret/*", "capabilities": ["read", "sudo"]}]}]}
        out = m2.audit_vault_exports(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_politica_estreita_ok(self):
        data = {"policies": [{"name": "p", "rules": [
            {"path": "secret/app", "capabilities": ["read"]}]}]}
        self.assertEqual(m2.audit_vault_exports(j(data))["total"], 0)


class KeepassTest(unittest.TestCase):
    def test_xml_sem_expiracao(self):
        xml = """<KeePassFile><Root><Group><Entry>
          <String><Key>Title</Key><Value>Site</Value></String>
          <String><Key>UserName</Key><Value>u</Value></String>
          <String><Key>Password</Key><Value>p</Value></String>
          <Times><ExpiryTime>0001-01-01T00:00:00Z</ExpiryTime></Times>
          </Entry></Group></Root></KeePassFile>"""
        out = m2.audit_keepass_exports(xml)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["entries_checked"], 1)
        self.assertNotIn(">p<", j(out))

    def test_csv_sem_expiracao(self):
        csv_text = "Title,Username,Password,URL,Expires\nSite,u,p,https://x,\n"
        out = m2.audit_keepass_exports(csv_text)
        self.assertEqual(out["total"], 1)

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_keepass_exports("<KeePassFile><unclosed")


class BitwardenTest(unittest.TestCase):
    def test_item_compartilhado(self):
        data = {"items": [{"id": "1", "name": "Login", "type": 1,
                           "collectionIds": ["c1"], "organizationId": "o1",
                           "login": {"username": "u", "totp": "otpauth://x"}}]}
        out = m2.audit_bitwarden_exports(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "shared_item")

    def test_login_sem_totp(self):
        data = {"items": [{"id": "2", "name": "Login", "type": 1,
                           "login": {"username": "u"}}]}
        out = m2.audit_bitwarden_exports(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["rule_id"], "login_without_totp")

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_bitwarden_exports([])


class SecretAgeTest(unittest.TestCase):
    def test_antigo(self):
        data = {"secrets": [{"name": "db", "created_at": "2026-01-01T00:00:00Z"}]}
        out = m2.audit_secret_age(j(data), rotation_days=90, now=NOW)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["extra"]["age_days"], 340)

    def test_recente_ok(self):
        data = {"secrets": [{"name": "db", "created_at": "2026-12-01T00:00:00Z"}]}
        self.assertEqual(m2.audit_secret_age(j(data), rotation_days=90, now=NOW)["total"], 0)

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_secret_age({"secrets": []}, rotation_days=0)


class SecretScopeTest(unittest.TestCase):
    def test_escopo_amplo(self):
        data = {"secrets": [{"name": "tok", "scopes": ["read", "*"]}]}
        out = m2.audit_secret_scope(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["severity"], "high")

    def test_escopo_estreito_ok(self):
        data = {"secrets": [{"name": "tok", "scopes": ["read"]}]}
        self.assertEqual(m2.audit_secret_scope(j(data))["total"], 0)


class SecretEntropyTest(unittest.TestCase):
    def test_segredo_fraco(self):
        data = {"secrets": [{"name": "tok", "value": "aaaaaaaaaaaa"}]}
        out = m2.audit_secret_entropy(j(data))
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["extra"]["entropy_bits"], 0.0)
        self.assertNotIn("aaaaaaaaaaaa", j(out))

    def test_segredo_forte_ok(self):
        data = {"secrets": [{"name": "tok", "value": "K7$mQ9!zX2@pL8vR4w"}]}
        self.assertEqual(m2.audit_secret_entropy(j(data))["total"], 0)

    def test_min_bits_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_secret_entropy({"secrets": []}, min_bits=-1)


class Base64SecretsTest(unittest.TestCase):
    def test_base64_com_segredo(self):
        encoded = base64.b64encode(b"api_key=supersecretvalue123").decode()
        out = m2.audit_base64_secrets({"a.py": f"blob = '{encoded}'\n"})
        self.assertEqual(out["total"], 1)
        self.assertNotIn(encoded, j(out))

    def test_base64_inocente_ok(self):
        encoded = base64.b64encode(b"hello world, this is a test").decode()
        self.assertEqual(m2.audit_base64_secrets({"a.py": f"x = '{encoded}'\n"})["total"], 0)


class DockerSecretsTest(unittest.TestCase):
    def test_sem_rotacao(self):
        data = {"secrets": [{"name": "db_pass", "created_at": "2026-01-01T00:00:00Z"}]}
        out = m2.audit_docker_secrets(j(data), rotation_days=90, now=NOW)
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["findings"][0]["extra"]["age_days"], 340)

    def test_recente_ok(self):
        data = {"secrets": [{"name": "db_pass", "created_at": "2026-12-01T00:00:00Z"}]}
        self.assertEqual(m2.audit_docker_secrets(j(data), rotation_days=90, now=NOW)["total"], 0)

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            m2.audit_docker_secrets({"secrets": []}, rotation_days=0)


class TerraformVariablesTest(unittest.TestCase):
    def test_variavel_sensivel(self):
        text = 'db_password = "hunter2"\nfoo = var.bar\n'
        out = m2.audit_terraform_variables(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_sem_variaveis_sensiveis(self):
        self.assertEqual(m2.audit_terraform_variables('region = "us-east-1"\n')["total"], 0)


class AnsibleVaultTest(unittest.TestCase):
    def test_segredo_sem_vault(self):
        text = "db_password: hunter2\n"
        out = m2.audit_ansible_vault_usage(text)
        self.assertEqual(out["total"], 1)
        self.assertNotIn("hunter2", j(out))

    def test_arquivo_com_vault_ok(self):
        text = "db_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n"
        self.assertEqual(m2.audit_ansible_vault_usage(text)["total"], 0)


if __name__ == "__main__":
    unittest.main()
