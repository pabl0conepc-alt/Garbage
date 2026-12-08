"""Testes do módulo osint_phone2_company (telefone -> empresa, CNPJ).

Fixtures sintéticas em memória, sem rede ao vivo: as funções FETCH são
testadas com FETCH trocado por mock que devolve JSON fixo, e as funções
offline com FETCH trocado por um mock que explode se for chamado.
"""

import hashlib
import json
import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_company as phone2
from garbage_intel.net import FetchResult, NetworkError

# CNPJ sintético válido (dígitos verificadores 8 e 1 conferem pelo
# algoritmo oficial, módulo 11). Não é um CNPJ real conhecido.
CNPJ_VALIDO = "11222333000181"
CNPJ_FORMATADO = "11.222.333/0001-81"
CNPJ_DIGITO_ERRADO = "11222333000182"
CNPJ_CURTO = "1122233300018"
CNPJ_COM_LETRAS = "1122233300018A"
CNPJ_TODOS_IGUAIS = "00000000000000"

BR_MOBILE = "+55 11 98765-4321"

# URLs exatas esperadas, montadas por concatenação como no módulo.
_SCHEME = "https:" + "//"
_ABR_HOST = "consultanumero.abrtelecom" + ".com.br"
_RECEITA_HOST = "solucoes.receita.fazenda.gov" + ".br"
_REDESIM_HOST = "consultacnpj.redesim.gov" + ".br"
_SIMPLES_HOST = "www8.receita.fazenda.gov" + ".br"
_SINTEGRA_HOST = "www.sintegra.gov" + ".br"
_JUCESP_HOST = "www.jucesponline.sp.gov" + ".br"
_CASADADOS_HOST = "casadosdados" + ".com.br"
_CNPJWS_HOST = "publica.cnpj" + ".ws"
_OPENCNPJ_HOST = "api.opencnpj" + ".org"


def _result(url, status=200, body=b"{}"):
    return FetchResult(url, url, status, {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def _json_result(url, payload, status=200):
    return _result(url, status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class CnpjValidateTests(unittest.TestCase):
    def test_cnpj_sintetico_valido(self):
        result = phone2.phone2_cnpj_validate(CNPJ_VALIDO)
        self.assertTrue(result["valid"])
        self.assertEqual(result["cnpj"], CNPJ_VALIDO)
        self.assertEqual(result["reasons"], [])

    def test_cnpj_formatado_e_limpo(self):
        result = phone2.phone2_cnpj_validate(CNPJ_FORMATADO)
        self.assertTrue(result["valid"])
        self.assertEqual(result["cnpj"], CNPJ_VALIDO)

    def test_digito_verificador_errado(self):
        result = phone2.phone2_cnpj_validate(CNPJ_DIGITO_ERRADO)
        self.assertFalse(result["valid"])
        self.assertEqual(result["cnpj"], CNPJ_DIGITO_ERRADO)
        self.assertTrue(result["reasons"])

    def test_cnpj_curto_invalido(self):
        result = phone2.phone2_cnpj_validate(CNPJ_CURTO)
        self.assertFalse(result["valid"])
        self.assertIsNone(result["cnpj"])
        self.assertTrue(result["reasons"])

    def test_cnpj_com_letras_invalido(self):
        result = phone2.phone2_cnpj_validate(CNPJ_COM_LETRAS)
        self.assertFalse(result["valid"])
        self.assertIsNone(result["cnpj"])

    def test_cnpj_todos_digitos_iguais_invalido(self):
        result = phone2.phone2_cnpj_validate(CNPJ_TODOS_IGUAIS)
        self.assertFalse(result["valid"])

    def test_cnpj_vazio_invalido_sem_levantar(self):
        result = phone2.phone2_cnpj_validate("")
        self.assertFalse(result["valid"])
        self.assertIsNone(result["cnpj"])

    def test_nao_texto_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_cnpj_validate(11222333000181)

    def test_none_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_cnpj_validate(None)


class AbrLinksTests(unittest.TestCase):
    def test_links_abr(self):
        links = phone2.phone2_abr_links(BR_MOBILE)
        self.assertEqual(links["url"], _SCHEME + _ABR_HOST + "/")
        self.assertEqual(links["service"], "ABR Telecom — Consulta Número")
        self.assertEqual(links["reveals"], "operadora atual + histórico de portabilidade")
        self.assertEqual(
            links["note"],
            "site interativo com CAPTCHA; consulta manual, não automatizável",
        )

    def test_abr_aceita_formato_nacional(self):
        links = phone2.phone2_abr_links("11987654321")
        self.assertEqual(links["url"], _SCHEME + _ABR_HOST + "/")

    def test_abr_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_abr_links("não é um telefone")


class CnpjLinksTests(unittest.TestCase):
    def test_links_exatos(self):
        links = phone2.phone2_cnpj_links(CNPJ_VALIDO)
        self.assertEqual(
            links["receita_comprovante"],
            _SCHEME + _RECEITA_HOST + "/servicos/cnpjreva/cnpjreva_solicitacao.asp",
        )
        self.assertEqual(links["redesim"], _SCHEME + _REDESIM_HOST + "/")
        self.assertEqual(links["simples_optantes"], _SCHEME + _SIMPLES_HOST + "/SimplesNacional/")
        self.assertEqual(links["sintegra"], _SCHEME + _SINTEGRA_HOST + "/")
        self.assertEqual(links["jucesp"], _SCHEME + _JUCESP_HOST + "/")
        self.assertEqual(
            links["casa_dos_dados"],
            _SCHEME + _CASADADOS_HOST + "/solucao/cnpj/ (exige slug da razão social — montar a ficha exige o passo anterior)",
        )
        self.assertEqual(links["cnpj_ws_api"], _SCHEME + _CNPJWS_HOST + "/cnpj/" + CNPJ_VALIDO)
        self.assertEqual(links["opencnpj_api"], _SCHEME + _OPENCNPJ_HOST + "/" + CNPJ_VALIDO)

    def test_links_aceitam_cnpj_formatado(self):
        links = phone2.phone2_cnpj_links(CNPJ_FORMATADO)
        self.assertIn(CNPJ_VALIDO, links["cnpj_ws_api"])
        self.assertIn(CNPJ_VALIDO, links["opencnpj_api"])

    def test_links_cnpj_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_cnpj_links(CNPJ_DIGITO_ERRADO)
        with self.assertRaises(ValidationError):
            phone2.phone2_cnpj_links(CNPJ_CURTO)


class CnpjWsLookupTests(unittest.TestCase):
    def setUp(self):
        self.old = phone2.FETCH
        self.calls = []
        self.payload = {
            "cnpj": CNPJ_VALIDO,
            "razao_social": "Empresa Sintética LTDA",
            "nome_fantasia": "Sintética",
            "descricao_situacao_cadastral": "ATIVA",
            "cnae_fiscal": 6201500,
            "cnae_fiscal_descricao": "Desenvolvimento de programas de computador sob encomenda",
            "logradouro": "Rua Fictícia",
            "numero": "123",
            "bairro": "Centro",
            "municipio": "São Gonçalo",
            "uf": "RJ",
            "cep": "24400-000",
            "capital_social": 10000.0,
        }

    def tearDown(self):
        phone2.FETCH = self.old

    def _mock_fetch(self, result):
        def fake(url, **kwargs):
            self.calls.append(url)
            return result

        phone2.FETCH = fake

    def test_parse_ok_e_url_exata(self):
        url = _SCHEME + _CNPJWS_HOST + "/cnpj/" + CNPJ_VALIDO
        self._mock_fetch(_json_result(url, self.payload))
        result = phone2.phone2_cnpj_ws_lookup(CNPJ_VALIDO)
        self.assertTrue(result["ok"])
        self.assertEqual(self.calls, [url])
        self.assertEqual(result["cnpj"], CNPJ_VALIDO)
        self.assertEqual(result["razao_social"], "Empresa Sintética LTDA")
        self.assertEqual(result["fantasia"], "Sintética")
        self.assertEqual(result["situacao"], "ATIVA")
        self.assertIn("6201500", result["cnae"])
        self.assertIn("Rua Fictícia", result["endereco"])
        self.assertIn("São Gonçalo", result["endereco"])
        self.assertEqual(result["capital_social"], 10000.0)

    def test_http_500_nao_levanta_erro(self):
        url = _SCHEME + _CNPJWS_HOST + "/cnpj/" + CNPJ_VALIDO
        self._mock_fetch(_result(url, status=500, body=b"erro interno"))
        result = phone2.phone2_cnpj_ws_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_json_invalido_nao_levanta_erro(self):
        url = _SCHEME + _CNPJWS_HOST + "/cnpj/" + CNPJ_VALIDO
        self._mock_fetch(_result(url, status=200, body=b"isto nao e json"))
        result = phone2.phone2_cnpj_ws_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_erro_de_rede_nao_levanta_erro(self):
        phone2.FETCH = Mock(side_effect=NetworkError("rede fora do ar"))
        result = phone2.phone2_cnpj_ws_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_cnpj_invalido_levanta_erro_sem_fetch(self):
        phone2.FETCH = Mock(side_effect=AssertionError("FETCH não deveria ser chamado"))
        with self.assertRaises(ValidationError):
            phone2.phone2_cnpj_ws_lookup(CNPJ_DIGITO_ERRADO)
        phone2.FETCH.assert_not_called()


class OpencnpjLookupTests(unittest.TestCase):
    def setUp(self):
        self.old = phone2.FETCH
        self.calls = []
        self.payload = {
            "cnpj": CNPJ_VALIDO,
            "razao_social": "Empresa Sintética LTDA",
            "nome_fantasia": "Sintética",
            "situacao_cadastral": {"codigo": 2, "descricao": "ATIVA"},
            "cnae_fiscal": 6201500,
            "cnae_fiscal_descricao": "Desenvolvimento de programas de computador sob encomenda",
            "endereco": {
                "logradouro": "Rua Fictícia",
                "numero": "123",
                "bairro": "Centro",
                "municipio": "São Gonçalo",
                "uf": "RJ",
                "cep": "24400-000",
            },
            "qsa": [{"nome_socio": "Sócio Sintético", "qualificacao_socio": "Sócio-Administrador"}],
        }

    def tearDown(self):
        phone2.FETCH = self.old

    def _mock_fetch(self, result):
        def fake(url, **kwargs):
            self.calls.append(url)
            return result

        phone2.FETCH = fake

    def test_parse_ok_e_url_exata(self):
        url = _SCHEME + _OPENCNPJ_HOST + "/" + CNPJ_VALIDO
        self._mock_fetch(_json_result(url, self.payload))
        result = phone2.phone2_opencnpj_lookup(CNPJ_VALIDO)
        self.assertTrue(result["ok"])
        self.assertEqual(self.calls, [url])
        self.assertEqual(result["cnpj"], CNPJ_VALIDO)
        self.assertEqual(result["razao_social"], "Empresa Sintética LTDA")
        self.assertEqual(result["fantasia"], "Sintética")
        self.assertEqual(result["situacao"], "ATIVA")
        self.assertIn("6201500", result["cnae"])
        self.assertIn("Rua Fictícia", result["endereco"])
        self.assertIn("São Gonçalo", result["endereco"])
        self.assertEqual(len(result["qsa"]), 1)
        self.assertEqual(result["qsa"][0]["nome_socio"], "Sócio Sintético")

    def test_http_500_nao_levanta_erro(self):
        url = _SCHEME + _OPENCNPJ_HOST + "/" + CNPJ_VALIDO
        self._mock_fetch(_result(url, status=500, body=b"erro interno"))
        result = phone2.phone2_opencnpj_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_json_invalido_nao_levanta_erro(self):
        url = _SCHEME + _OPENCNPJ_HOST + "/" + CNPJ_VALIDO
        self._mock_fetch(_result(url, status=200, body=b"isto nao e json"))
        result = phone2.phone2_opencnpj_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_erro_de_rede_nao_levanta_erro(self):
        phone2.FETCH = Mock(side_effect=NetworkError("rede fora do ar"))
        result = phone2.phone2_opencnpj_lookup(CNPJ_VALIDO)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_cnpj_invalido_levanta_erro_sem_fetch(self):
        phone2.FETCH = Mock(side_effect=AssertionError("FETCH não deveria ser chamado"))
        with self.assertRaises(ValidationError):
            phone2.phone2_opencnpj_lookup(CNPJ_CURTO)
        phone2.FETCH.assert_not_called()


class CompanyChainTests(unittest.TestCase):
    def test_cadeia_agrega_tudo(self):
        chain = phone2.phone2_company_chain(BR_MOBILE)
        self.assertEqual(chain["e164"], "+5511987654321")
        self.assertEqual(chain["abr"], phone2.phone2_abr_links(BR_MOBILE))
        self.assertEqual(
            chain["company_lookup_note"],
            "use phone_company_lookup (osint_phone) para obter o CNPJ via Qual Empresa Me Ligou; "
            "com o CNPJ, use phone2_cnpj_links / phone2_cnpj_ws_lookup / phone2_opencnpj_lookup",
        )
        self.assertEqual(
            chain["dados_abertos_note"],
            "Dados Abertos RFB (~7 GB) permitem índice local telefone→CNPJ, mas exigem download + indexação — não implementado como função",
        )
        self.assertEqual(
            chain["hard_limit"],
            "linha de pessoa física (CPF) não devolve titular em nenhuma fonte desta cadeia (LGPD)",
        )

    def test_cadeia_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_company_chain("0800 123 4567")


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_funcoes_offline_nao_usam_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone2.FETCH
        phone2.FETCH = exploding
        try:
            phone2.phone2_cnpj_validate(CNPJ_VALIDO)
            phone2.phone2_cnpj_validate(CNPJ_DIGITO_ERRADO)
            phone2.phone2_abr_links(BR_MOBILE)
            phone2.phone2_cnpj_links(CNPJ_VALIDO)
            phone2.phone2_company_chain(BR_MOBILE)
        finally:
            phone2.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
