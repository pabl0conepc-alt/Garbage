"""Testes dos conectores OSINT de identidade (username, e-mail e telefone).

Fixtures sintéticas em memória; nenhuma rede ao vivo. O FETCH do módulo é
substituído por fakes que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_identity
from garbage_intel.net import FetchResult, NetworkError


def _result(url: str, status: int, body: bytes, headers: dict | None = None) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=body,
        sha256="0" * 64,
        address="203.0.113.1",
        elapsed_ms=1,
    )


def _json_result(url: str, status: int, payload, headers: dict | None = None) -> FetchResult:
    return _result(url, status, json.dumps(payload).encode("utf-8"), headers=headers)


# Lista de sites no formato do dataset WhatsMyName (wmn-data.json).
WMN_SITES = [
    {
        "name": "GitHub",
        "uri_check": "https://github.com/{account}",
        "e_code": 200,
        "e_string": "octocat",
        "m_code": 404,
        "m_string": "Not Found",
    },
    {
        "name": "Exemplo",
        "uri_check": "https://exemplo.test/{account}",
        "e_code": 200,
        "e_string": "perfil de",
        "m_code": 404,
    },
]

HOLEHE_SITES = [
    {
        "name": "ExemploMail",
        "url": "https://exemplo.test/recover?email={email}",
        "method": "POST",
        "payload": {"email": "{email}"},
        "found_markers": ["enviamos um link"],
        "not_found_markers": ["não encontramos essa conta"],
    },
    {
        "name": "OutroMail",
        "url": "https://outro.test/check/{email}",
        "method": "GET",
        "found_markers": ["conta existe"],
        "not_found_markers": ["conta inexistente"],
    },
]


class _FetchMocker:
    """Troca o FETCH do módulo por um stub e restaura no tearDown."""

    def setUp(self):
        self._original_fetch = osint_sources_identity.FETCH
        self.calls: list[dict] = []

    def tearDown(self):
        osint_sources_identity.FETCH = self._original_fetch

    def install(self, handler):
        def fake(url, **kwargs):
            self.calls.append({"url": url, **kwargs})
            return handler(url, **kwargs)

        osint_sources_identity.FETCH = fake


class SourcesTests(unittest.TestCase):
    def test_todas_as_fontes_registradas(self):
        esperadas = {
            "whatsmyname",
            "blackbird",
            "social-analyzer",
            "holehe",
            "hunter",
            "emailrep",
            "veriphone",
            "numverify",
            "opencnam",
            "mxtoolbox",
        }
        self.assertEqual(set(osint_sources_identity.SOURCES), esperadas)

    def test_entradas_tem_campos_obrigatorios(self):
        for slug, entry in osint_sources_identity.SOURCES.items():
            with self.subTest(slug=slug):
                self.assertIsInstance(entry["name"], str)
                self.assertTrue(entry["name"])
                self.assertTrue(entry["url"].startswith("https://"))
                self.assertIsInstance(entry["needs_key"], bool)
                self.assertIsInstance(entry["free_tier"], str)
                self.assertTrue(entry["free_tier"])
                self.assertIsInstance(entry["functions"], list)
                self.assertTrue(entry["functions"])

    def test_funcoes_listadas_existem_no_modulo(self):
        for entry in osint_sources_identity.SOURCES.values():
            for name in entry["functions"]:
                with self.subTest(funcao=name):
                    self.assertIn(name, osint_sources_identity.__all__)
                    self.assertTrue(callable(getattr(osint_sources_identity, name)))

    def test_chaves_sao_necessarias_so_onde_declarado(self):
        com_chave = {
            slug for slug, e in osint_sources_identity.SOURCES.items() if e["needs_key"]
        }
        self.assertEqual(com_chave, {"hunter", "emailrep", "veriphone", "numverify", "opencnam"})


class WhatsMyNameTests(_FetchMocker, unittest.TestCase):
    def test_encontra_e_nao_encontra(self):
        def handler(url, **kwargs):
            if "github.com" in url:
                return _result(url, 200, b"<html>perfil de octocat</html>")
            return _result(url, 404, b"Not Found")

        self.install(handler)
        out = osint_sources_identity.whatsmyname_check("octocat", WMN_SITES)
        self.assertEqual(out["source"], "whatsmyname")
        self.assertTrue(out["ok"])
        self.assertEqual(out["found"], ["GitHub"])
        self.assertEqual(out["not_found"], ["Exemplo"])
        self.assertEqual(out["checked"], 2)
        self.assertTrue(out["results"]["GitHub"]["exists"])
        self.assertFalse(out["results"]["Exemplo"]["exists"])

    def test_marcador_em_200_sem_perfil(self):
        self.install(lambda url, **kw: _result(url, 200, b"<html>Not Found</html>"))
        out = osint_sources_identity.whatsmyname_check("fantasma", WMN_SITES)
        self.assertEqual(out["found"], [])
        # GitHub casa o m_string ("Not Found") -> False; Exemplo não tem
        # m_string e o e_string não aparece -> inconclusivo (unknown).
        self.assertEqual(out["not_found"], ["GitHub"])
        self.assertEqual([u["name"] for u in out["unknown"]], ["Exemplo"])

    def test_rate_limit_429_marca_unknown_e_flag(self):
        self.install(
            lambda url, **kw: _result(url, 429, b"", headers={"Retry-After": "60"})
        )
        out = osint_sources_identity.whatsmyname_check("octocat", WMN_SITES)
        self.assertTrue(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(len(out["unknown"]), 2)
        self.assertEqual(out["results"]["GitHub"]["retry_after_seconds"], 60)

    def test_erro_de_rede_vira_unknown_sem_excecao(self):
        def handler(url, **kwargs):
            raise NetworkError("timeout")

        self.install(handler)
        out = osint_sources_identity.whatsmyname_check("octocat", WMN_SITES)
        self.assertTrue(out["ok"])
        self.assertEqual(out["found"], [])
        self.assertEqual(len(out["unknown"]), 2)
        self.assertIn("timeout", out["results"]["GitHub"]["error"])

    def test_status_inesperado_vira_unknown(self):
        self.install(lambda url, **kw: _result(url, 500, b"erro interno"))
        out = osint_sources_identity.whatsmyname_check("octocat", WMN_SITES)
        self.assertIsNone(out["results"]["GitHub"]["exists"])
        self.assertIn("500", out["results"]["GitHub"]["error"])

    def test_username_invalido(self):
        for ruim in ("", "  ", "com espaço", "a/b", "x" * 65):
            with self.subTest(ruim=ruim), self.assertRaises(ValidationError):
                osint_sources_identity.whatsmyname_check(ruim, WMN_SITES)

    def test_lista_de_sites_invalida(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.whatsmyname_check("octocat", [])
        with self.assertRaises(ValidationError):
            osint_sources_identity.whatsmyname_check(
                "octocat", [{"name": "X", "uri_check": "https://x.test/sem-placeholder"}]
            )
        with self.assertRaises(ValidationError):
            osint_sources_identity.whatsmyname_check("octocat", [{"name": "X"}])

    def test_dataset_url(self):
        out = osint_sources_identity.whatsmyname_dataset_url()
        self.assertEqual(out["source"], "whatsmyname")
        self.assertTrue(out["ok"])
        self.assertEqual(
            out["dataset_url"],
            "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json",
        )
        self.assertEqual(out["license"], "CC BY-SA")


class BlackbirdTests(_FetchMocker, unittest.TestCase):
    def test_username(self):
        self.install(lambda url, **kw: _result(url, 200, b"perfil de octocat"))
        out = osint_sources_identity.blackbird_check("octocat", WMN_SITES)
        self.assertEqual(out["source"], "blackbird")
        self.assertEqual(out["username"], "octocat")
        self.assertEqual(out["found"], ["GitHub", "Exemplo"])

    def test_email_como_alvo(self):
        self.install(lambda url, **kw: _result(url, 404, b"Not Found"))
        out = osint_sources_identity.blackbird_check("alguem@exemplo.test", WMN_SITES)
        self.assertEqual(out["email"], "alguem@exemplo.test")
        self.assertEqual(out["not_found"], ["GitHub", "Exemplo"])

    def test_alvo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.blackbird_check("", WMN_SITES)
        with self.assertRaises(ValidationError):
            osint_sources_identity.blackbird_check("não-é-email@", WMN_SITES)


class SocialAnalyzerTests(_FetchMocker, unittest.TestCase):
    def test_checa_username(self):
        self.install(lambda url, **kw: _result(url, 200, b"perfil de octocat"))
        out = osint_sources_identity.social_analyzer_check("octocat", WMN_SITES)
        self.assertEqual(out["source"], "social-analyzer")
        self.assertTrue(out["ok"])
        self.assertEqual(out["found"], ["GitHub", "Exemplo"])

    def test_username_invalido(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.social_analyzer_check("usuário!", WMN_SITES)


class HoleheTests(_FetchMocker, unittest.TestCase):
    def test_sem_confirm_recusa(self):
        with self.assertRaises(ValidationError) as ctx:
            osint_sources_identity.holehe_check("alguem@exemplo.test", HOLEHE_SITES)
        self.assertIn("confirm=True", str(ctx.exception))

    def test_registrado_e_nao_registrado(self):
        def handler(url, **kwargs):
            if "exemplo.test/recover" in url:
                return _result(url, 200, b"Enviamos um link de redefinicao")
            return _result(url, 200, b"conta inexistente")

        self.install(handler)
        out = osint_sources_identity.holehe_check(
            "alguem@exemplo.test", HOLEHE_SITES, confirm=True
        )
        self.assertEqual(out["source"], "holehe")
        self.assertTrue(out["ok"])
        self.assertEqual(out["registered"], ["ExemploMail"])
        self.assertEqual(out["not_registered"], ["OutroMail"])
        self.assertIn("warning", out)

    def test_post_envia_payload_com_email(self):
        def handler(url, **kwargs):
            if kwargs.get("method") == "POST":
                payload = json.loads(kwargs["body"].decode("utf-8"))
                self.assertEqual(payload, {"email": "alguem@exemplo.test"})
                return _result(url, 200, "não encontramos essa conta".encode("utf-8"))
            return _result(url, 200, b"conta inexistente")

        self.install(handler)
        out = osint_sources_identity.holehe_check(
            "alguem@exemplo.test", HOLEHE_SITES, confirm=True
        )
        self.assertEqual(out["not_registered"], ["ExemploMail", "OutroMail"])

    def test_rate_limit_429(self):
        self.install(
            lambda url, **kw: _result(url, 429, b"", headers={"Retry-After": "120"})
        )
        out = osint_sources_identity.holehe_check(
            "alguem@exemplo.test", HOLEHE_SITES, confirm=True
        )
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["results"]["ExemploMail"]["retry_after_seconds"], 120)

    def test_email_invalido_e_lista_vazia(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.holehe_check("sem-arroba", HOLEHE_SITES, confirm=True)
        with self.assertRaises(ValidationError):
            osint_sources_identity.holehe_check(
                "alguem@exemplo.test", [], confirm=True
            )
        with self.assertRaises(ValidationError):
            osint_sources_identity.holehe_check(
                "alguem@exemplo.test",
                [{"name": "X", "url": "https://x.test/sem-placeholder"}],
                confirm=True,
            )


class HunterTests(_FetchMocker, unittest.TestCase):
    def _domain_payload(self):
        return {
            "data": {
                "domain": "exemplo.test",
                "organization": "Exemplo SA",
                "pattern": "{first}.{last}",
                "disposable": False,
                "webmail": False,
                "emails": [
                    {
                        "value": "ana.silva@exemplo.test",
                        "type": "personal",
                        "confidence": 92,
                        "first_name": "Ana",
                        "last_name": "Silva",
                        "position": "CTO",
                        "seniority": "executive",
                        "department": "it",
                        "phone_number": None,
                        "linkedin": None,
                    }
                ],
            }
        }

    def test_domain_search_sucesso(self):
        self.install(
            lambda url, **kw: _json_result(url, 200, self._domain_payload())
        )
        with patch.dict(os.environ, {"HUNTER_API_KEY": "chave-teste"}):
            out = osint_sources_identity.hunter_domain_search("exemplo.test")
        self.assertEqual(out["source"], "hunter")
        self.assertTrue(out["ok"])
        self.assertEqual(out["organization"], "Exemplo SA")
        self.assertEqual(out["pattern"], "{first}.{last}")
        self.assertEqual(out["emails_count"], 1)
        self.assertEqual(out["emails"][0]["value"], "ana.silva@exemplo.test")
        self.assertIn("api.hunter.io", self.calls[0]["url"])
        self.assertIn("api.hunter.io", self.calls[0]["allowed_hosts"])

    def test_email_finder_sucesso(self):
        payload = {
            "data": {
                "email": "ana.silva@exemplo.test",
                "score": 92,
                "position": "CTO",
                "company": "Exemplo SA",
                "sources": [{"domain": "exemplo.test"}],
            }
        }
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.hunter_email_finder(
            "Ana", "Silva", "exemplo.test", api_key="chave-teste"
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["email"], "ana.silva@exemplo.test")
        self.assertEqual(out["score"], 92)
        self.assertEqual(out["sources_count"], 1)

    def test_sem_chave(self):
        with patch.dict(os.environ, {}, clear=True):
            out = osint_sources_identity.hunter_domain_search("exemplo.test")
        self.assertFalse(out["ok"])
        self.assertIn("HUNTER_API_KEY", out["error"])

    def test_rate_limit_429_com_retry_after(self):
        self.install(
            lambda url, **kw: _result(url, 429, b"", headers={"Retry-After": "30"})
        )
        out = osint_sources_identity.hunter_domain_search(
            "exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["status"], 429)
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 30)

    def test_erro_http_403_e_json_invalido(self):
        self.install(lambda url, **kw: _result(url, 403, b"Forbidden"))
        out = osint_sources_identity.hunter_domain_search(
            "exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)
        self.install(lambda url, **kw: _result(url, 200, b"{nao-json"))
        out = osint_sources_identity.hunter_domain_search(
            "exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])

    def test_erros_da_api_no_corpo(self):
        payload = {"errors": [{"code": 401, "details": "chave inválida"}]}
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.hunter_domain_search(
            "exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])

    def test_timeout_nao_levanta_excecao(self):
        def handler(url, **kwargs):
            raise NetworkError("timeout")

        self.install(handler)
        out = osint_sources_identity.hunter_domain_search(
            "exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertIn("timeout", out["error"])

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.hunter_domain_search("não-é-domínio")
        with self.assertRaises(ValidationError):
            osint_sources_identity.hunter_email_finder("Ana", "Silva", "x")


class EmailRepTests(_FetchMocker, unittest.TestCase):
    def _payload(self):
        return {
            "email": "alguem@exemplo.test",
            "reputation": "high",
            "suspicious": False,
            "references": 12,
            "details": {
                "blacklisted": False,
                "malicious_activity": False,
                "malicious_activity_recent": False,
                "credentials_leaked": True,
                "data_breach": True,
                "first_seen": "2020-01-01",
                "last_seen": "2026-01-01",
                "domain_exists": True,
                "domain_reputation": "high",
                "days_since_domain_creation": 2000,
            },
            "profiles": ["github"],
        }

    def test_sucesso(self):
        self.install(lambda url, **kw: _json_result(url, 200, self._payload()))
        out = osint_sources_identity.emailrep_check(
            "alguem@exemplo.test", api_key="chave-teste"
        )
        self.assertEqual(out["source"], "emailrep")
        self.assertTrue(out["ok"])
        self.assertEqual(out["reputation"], "high")
        self.assertFalse(out["suspicious"])
        self.assertTrue(out["credentials_leaked"])
        self.assertTrue(out["data_breach"])
        self.assertEqual(out["profiles"], ["github"])
        self.assertIn("emailrep.io", self.calls[0]["allowed_hosts"])
        self.assertEqual(self.calls[0]["headers"]["Key"], "chave-teste")

    def test_sem_chave_e_404(self):
        with patch.dict(os.environ, {}, clear=True):
            out = osint_sources_identity.emailrep_check("alguem@exemplo.test")
        self.assertFalse(out["ok"])
        self.assertIn("EMAILREP_API_KEY", out["error"])
        self.install(lambda url, **kw: _result(url, 404, b"not found"))
        out = osint_sources_identity.emailrep_check(
            "alguem@exemplo.test", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.emailrep_check("sem-arroba")


class VeriphoneTests(_FetchMocker, unittest.TestCase):
    def _payload(self):
        return {
            "status": "success",
            "phone": "+5511999999999",
            "phone_valid": True,
            "phone_type": "mobile",
            "phone_region": "São Paulo",
            "country": "Brazil",
            "country_code": "BR",
            "country_prefix": "55",
            "international_number": "+55 11 99999-9999",
            "local_number": "11 99999-9999",
            "carrier": "Vivo",
        }

    def test_sucesso(self):
        self.install(lambda url, **kw: _json_result(url, 200, self._payload()))
        out = osint_sources_identity.veriphone_verify(
            "+55 (11) 99999-9999", api_key="chave-teste"
        )
        self.assertEqual(out["source"], "veriphone")
        self.assertTrue(out["ok"])
        self.assertTrue(out["phone_valid"])
        self.assertEqual(out["phone_type"], "mobile")
        self.assertEqual(out["carrier"], "Vivo")
        self.assertEqual(out["country"], "Brazil")
        self.assertIn("api.veriphone.io", self.calls[0]["allowed_hosts"])

    def test_numero_invalido(self):
        payload = dict(self._payload(), phone_valid=False, phone_type="", carrier="")
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.veriphone_verify(
            "+5511999999999", api_key="chave-teste"
        )
        self.assertTrue(out["ok"])
        self.assertFalse(out["phone_valid"])

    def test_sem_chave_e_telefone_invalido(self):
        with patch.dict(os.environ, {}, clear=True):
            out = osint_sources_identity.veriphone_verify("+5511999999999")
        self.assertFalse(out["ok"])
        self.assertIn("VERIPHONE_API_KEY", out["error"])
        for ruim in ("", "abc", "+55", "123", "+0", "9" * 20):
            with self.subTest(ruim=ruim), self.assertRaises(ValidationError):
                osint_sources_identity.veriphone_verify(ruim, api_key="x")

    def test_erro_da_api(self):
        payload = {"status": "error", "message": "chave inválida"}
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.veriphone_verify(
            "+5511999999999", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])


class NumVerifyTests(_FetchMocker, unittest.TestCase):
    def _payload(self):
        return {
            "valid": True,
            "number": "11999999999",
            "local_format": "11999999999",
            "international_format": "+5511999999999",
            "country_prefix": "+55",
            "country_code": "BR",
            "country_name": "Brazil",
            "location": "São Paulo",
            "carrier": "Vivo",
            "line_type": "mobile",
        }

    def test_sucesso(self):
        self.install(lambda url, **kw: _json_result(url, 200, self._payload()))
        out = osint_sources_identity.numverify_validate(
            "+5511999999999", api_key="chave-teste"
        )
        self.assertEqual(out["source"], "numverify")
        self.assertTrue(out["ok"])
        self.assertTrue(out["valid"])
        self.assertEqual(out["carrier"], "Vivo")
        self.assertEqual(out["line_type"], "mobile")
        self.assertIn("apilayer.net", self.calls[0]["allowed_hosts"])
        self.assertTrue(self.calls[0].get("allow_http"))

    def test_erro_da_api_no_corpo(self):
        payload = {
            "success": False,
            "error": {"code": 101, "type": "invalid_access_key", "info": "chave inválida"},
        }
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.numverify_validate(
            "+5511999999999", api_key="chave-teste"
        )
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])

    def test_sem_chave_e_telefone_invalido(self):
        with patch.dict(os.environ, {}, clear=True):
            out = osint_sources_identity.numverify_validate("+5511999999999")
        self.assertFalse(out["ok"])
        self.assertIn("NUMVERIFY_API_KEY", out["error"])
        with self.assertRaises(ValidationError):
            osint_sources_identity.numverify_validate("telefone", api_key="x")


class OpenCnamTests(_FetchMocker, unittest.TestCase):
    def test_sucesso_com_nome(self):
        payload = {
            "name": "JOHN DOE",
            "number": "+15551234567",
            "price": 0.0,
            "uri": "/v3/phone/+15551234567",
        }
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.opencnam_lookup("+15551234567", api_key="chave-teste")
        self.assertEqual(out["source"], "opencnam")
        self.assertTrue(out["ok"])
        self.assertEqual(out["name"], "JOHN DOE")
        self.assertTrue(out["found"])
        self.assertIn("api.opencnam.com", self.calls[0]["allowed_hosts"])

    def test_sem_nome_nao_encontrado(self):
        payload = {"name": "", "number": "+15551234567", "price": 0.0}
        self.install(lambda url, **kw: _json_result(url, 200, payload))
        out = osint_sources_identity.opencnam_lookup("5551234567", api_key="chave-teste")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])
        self.assertIsNone(out["name"])

    def test_sem_chave_e_numero_fora_dos_eua(self):
        with patch.dict(os.environ, {}, clear=True):
            out = osint_sources_identity.opencnam_lookup("+15551234567")
        self.assertFalse(out["ok"])
        self.assertIn("OPENCNAM_API_KEY", out["error"])
        with self.assertRaises(ValidationError):
            osint_sources_identity.opencnam_lookup("+5511999999999", api_key="x")


class MxtoolboxTests(_FetchMocker, unittest.TestCase):
    def test_supertool_url(self):
        out = osint_sources_identity.mxtoolbox_supertool_url("exemplo.test", "spf")
        self.assertEqual(out["source"], "mxtoolbox")
        self.assertTrue(out["ok"])
        self.assertEqual(
            out["url"],
            "https://mxtoolbox.com/SuperTool.aspx?action=spf%3aexemplo.test&run=toolpage",
        )

    def test_comando_e_dominio_invalidos(self):
        with self.assertRaises(ValidationError):
            osint_sources_identity.mxtoolbox_supertool_url("exemplo.test", "nmap")
        with self.assertRaises(ValidationError):
            osint_sources_identity.mxtoolbox_supertool_url("não-é-domínio")

    def test_check_sucesso(self):
        html = b"<html><body><h1>MX Lookup</h1><p>10 mail.exemplo.test</p></body></html>"
        self.install(lambda url, **kw: _result(url, 200, html))
        out = osint_sources_identity.mxtoolbox_check("exemplo.test", "mx")
        self.assertEqual(out["source"], "mxtoolbox")
        self.assertTrue(out["ok"])
        self.assertEqual(out["command"], "mx")
        self.assertIn("MX Lookup", out["page_snippet"])
        self.assertIn("mxtoolbox.com", out["lookup_url"])
        self.assertIn("mxtoolbox.com", self.calls[0]["allowed_hosts"])

    def test_rate_limit_429(self):
        self.install(
            lambda url, **kw: _result(url, 429, b"", headers={"Retry-After": "45"})
        )
        out = osint_sources_identity.mxtoolbox_check("exemplo.test")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 45)

    def test_pagina_de_captcha(self):
        html = b"<html><body>Please complete the captcha to continue</body></html>"
        self.install(lambda url, **kw: _result(url, 200, html))
        out = osint_sources_identity.mxtoolbox_check("exemplo.test")
        self.assertFalse(out["ok"])
        self.assertIn("anti-rob", out["error"])

    def test_erro_http(self):
        self.install(lambda url, **kw: _result(url, 503, b"indisponivel"))
        out = osint_sources_identity.mxtoolbox_check("exemplo.test")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 503)


if __name__ == "__main__":
    unittest.main()
