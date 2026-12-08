"""Testes do módulo osint_phone2_carrier (DDD, faixas especiais, operadora).

Fixtures sintéticas em memória, sem rede ao vivo: as funções offline são
testadas com o ``FETCH`` do módulo trocado por um mock que explode se for
chamado, e a única função de rede (temphonenumber) usa um mock de FETCH
com JSON fixo.
"""

import hashlib
import json
import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_carrier as phone2
from garbage_intel.net import FetchResult, NetworkError

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_MOBILE_DIGITS = "5511987654321"
BR_LANDLINE = "(11) 3456-7890"
BR_RIO_MOBILE = "21999887766"
US_NUMBER = "+1 212 555 0123"

# Links esperados, montados por concatenação como no módulo.
_SCHEME = "https:" + "//"


def _result(url, status, body, headers=None):
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def _temphone_fetch(payload, status=200):
    """Mock de FETCH para o temphonenumber: devolve o JSON fixo dado."""

    def fetch(url, **options):
        assert "temphonenumber.com" in url, url
        assert "number=%2B" in url, url
        return _result(url, status, json.dumps(payload).encode())

    return fetch


class DddTableTests(unittest.TestCase):
    def test_tem_67_ddds(self):
        self.assertEqual(len(phone2.phone2_ddd_table()), 67)

    def test_estrutura_de_cada_entrada(self):
        for ddd, info in phone2.phone2_ddd_table().items():
            self.assertEqual(set(info), {"state", "state_name", "region"}, ddd)
            self.assertEqual(len(ddd), 2, ddd)
            self.assertTrue(ddd.isdigit(), ddd)

    def test_sao_paulo_e_rio(self):
        table = phone2.phone2_ddd_table()
        self.assertEqual(table["11"]["state"], "SP")
        self.assertEqual(table["11"]["state_name"], "São Paulo")
        self.assertIn("metropolitana", table["11"]["region"])
        self.assertEqual(table["21"]["state"], "RJ")
        self.assertEqual(table["21"]["state_name"], "Rio de Janeiro")

    def test_todos_os_estados_tem_nome(self):
        table = phone2.phone2_ddd_table()
        self.assertEqual(table["61"]["state"], "DF")
        self.assertEqual(table["61"]["state_name"], "Distrito Federal")
        self.assertEqual(table["95"]["state"], "RR")
        self.assertEqual(table["95"]["state_name"], "Roraima")

    def test_reusa_a_tabela_do_osint_phone(self):
        from garbage_intel.modules.osint_phone import DDD

        table = phone2.phone2_ddd_table()
        self.assertEqual(set(table), set(DDD))
        for ddd, (state, region) in DDD.items():
            self.assertEqual(table[ddd]["state"], state, ddd)
            self.assertEqual(table[ddd]["region"], region, ddd)


class DddGeoTests(unittest.TestCase):
    def test_sao_paulo(self):
        geo = phone2.phone2_ddd_geo(BR_MOBILE)
        self.assertEqual(geo["e164"], "+5511987654321")
        self.assertEqual(geo["area_code"], "11")
        self.assertEqual(geo["state"], "SP")
        self.assertEqual(geo["state_name"], "São Paulo")
        self.assertIn("metropolitana", geo["region"])

    def test_rio(self):
        geo = phone2.phone2_ddd_geo(BR_RIO_MOBILE)
        self.assertEqual(geo["area_code"], "21")
        self.assertEqual(geo["state"], "RJ")
        self.assertEqual(geo["region"], "Rio de Janeiro e região metropolitana")

    def test_fora_do_brasil_sem_ddd(self):
        geo = phone2.phone2_ddd_geo(US_NUMBER)
        self.assertEqual(geo["e164"], "+12125550123")
        self.assertIn("reason", geo)
        self.assertIn("Brasil", geo["reason"])

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_ddd_geo("não é um telefone")


class SpecialRangeTests(unittest.TestCase):
    def test_telemarketing_0303(self):
        result = phone2.phone2_special_range_classify("0303 123 4567")
        self.assertEqual(result["kind"], "telemarketing")
        self.assertIn("telemarketing", result["meaning"])
        self.assertIsNone(result["e164"])

    def test_custo_compartilhado_0300(self):
        result = phone2.phone2_special_range_classify("0300 123 4567")
        self.assertEqual(result["kind"], "shared_cost")
        self.assertIn("compartilhado", result["meaning"])

    def test_doacao_0500(self):
        result = phone2.phone2_special_range_classify("0500 123 4567")
        self.assertEqual(result["kind"], "donation")
        self.assertIn("doa", result["meaning"])

    def test_gratuito_0800(self):
        result = phone2.phone2_special_range_classify("0800 123 4567")
        self.assertEqual(result["kind"], "toll_free")
        self.assertIn("gratuita", result["meaning"])

    def test_valor_adicionado_0900(self):
        result = phone2.phone2_special_range_classify("0900 123 4567")
        self.assertEqual(result["kind"], "premium_rate")
        self.assertIn("adicional", result["meaning"])

    def test_utilidade_publica_100_199(self):
        for number in ("190", "192", "100", "199"):
            result = phone2.phone2_special_range_classify(number)
            self.assertEqual(result["kind"], "public_utility", number)
            self.assertIn("utilidade", result["meaning"], number)

    def test_tarifa_local_4000_4009(self):
        for number in ("4002-8922", "4003 1234", "4009-0000"):
            result = phone2.phone2_special_range_classify(number)
            self.assertEqual(result["kind"], "local_rate", number)
            self.assertIn("local", result["meaning"], number)

    def test_movel_br(self):
        result = phone2.phone2_special_range_classify(BR_MOBILE)
        self.assertEqual(result["kind"], "mobile")
        self.assertEqual(result["e164"], "+5511987654321")

    def test_fixo_br(self):
        result = phone2.phone2_special_range_classify(BR_LANDLINE)
        self.assertEqual(result["kind"], "landline")
        self.assertEqual(result["e164"], "+551134567890")

    def test_regular_sem_faixa_especial(self):
        result = phone2.phone2_special_range_classify(US_NUMBER)
        self.assertEqual(result["kind"], "regular")
        self.assertEqual(result["e164"], "+12125550123")
        self.assertIn("sem faixa especial", result["meaning"])

    def test_numero_valido_sem_faixa_nao_levanta_erro(self):
        # Número válido sem faixa especial: classifica, não levanta erro.
        result = phone2.phone2_special_range_classify(BR_RIO_MOBILE)
        self.assertEqual(result["kind"], "mobile")

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_special_range_classify("abc")
        with self.assertRaises(ValidationError):
            phone2.phone2_special_range_classify("99")


class CarrierLinksTests(unittest.TestCase):
    def test_todas_as_urls(self):
        links = phone2.phone2_carrier_links(BR_MOBILE)
        self.assertEqual(links["abr_consulta"], _SCHEME + "consultanumero.abrtelecom.com.br/")
        self.assertEqual(links["trueguard"], _SCHEME + "trueguard.io/phone-validation")
        self.assertEqual(links["phonevalidator"], _SCHEME + "www.phonevalidator.com/carrier-lookup")
        self.assertEqual(links["six_x"], _SCHEME + "6xcom.com/carrier-lookup")
        self.assertEqual(links["smartphonevalidator"], _SCHEME + "smartphonevalidator.com/")
        self.assertEqual(links["buscafipe"], _SCHEME + "buscafipe.com/consulta-numero-telefone/")
        self.assertEqual(links["telelistas"], _SCHEME + "www.telelistas.net")
        self.assertEqual(links["guia_mais"], _SCHEME + "guiamais.com.br")
        self.assertEqual(
            links["sgmu_tup"],
            _SCHEME + "sistemas.anatel.gov.br/sgmu/TUP/Lista/frmConsulta.asp?SISQSModulo=17510",
        )

    def test_todas_as_urls_sao_https(self):
        for key, url in phone2.phone2_carrier_links(BR_MOBILE).items():
            if key == "notes":
                continue
            self.assertTrue(url.startswith("https://"), key)

    def test_notes_explica_captcha_e_limite_diario(self):
        notes = phone2.phone2_carrier_links(BR_MOBILE)["notes"]
        self.assertIn("CAPTCHA", notes)
        self.assertIn("ABR", notes)
        self.assertIn("Trueguard", notes)
        self.assertIn("PhoneValidator", notes)
        self.assertIn("diário", notes)

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_carrier_links("0800 123 4567")


class TemphoneCarrierTests(unittest.TestCase):
    def setUp(self):
        self._old = phone2.FETCH

    def tearDown(self):
        phone2.FETCH = self._old

    def test_sucesso_parseia_carrier_line_type_country(self):
        phone2.FETCH = _temphone_fetch({"carrier": "Vivo", "line_type": "mobile", "country": "BR"})
        result = phone2.phone2_temphone_carrier(BR_MOBILE)
        self.assertTrue(result["ok"])
        self.assertEqual(result["carrier"], "Vivo")
        self.assertEqual(result["line_type"], "mobile")
        self.assertEqual(result["country"], "BR")
        self.assertEqual(result["trust"], "low")
        self.assertIn("ABR", result["note"])

    def test_url_usa_e164_com_mais_codificado(self):
        seen = []

        def fetch(url, **options):
            seen.append(url)
            return _result(url, 200, json.dumps({"carrier": "Vivo"}).encode())

        phone2.FETCH = fetch
        phone2.phone2_temphone_carrier(BR_MOBILE)
        self.assertEqual(len(seen), 1)
        self.assertIn("www.temphonenumber.com/api/carrier-lookup", seen[0])
        self.assertIn("number=%2B" + BR_MOBILE_DIGITS, seen[0])

    def test_http_500_vira_ok_false_sem_excecao(self):
        phone2.FETCH = _temphone_fetch({"error": "boom"}, status=500)
        result = phone2.phone2_temphone_carrier(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)
        self.assertIn("500", result["error"])

    def test_json_invalido_vira_ok_false_sem_excecao(self):
        def fetch(url, **options):
            return _result(url, 200, b"isto nao e json {{")

        phone2.FETCH = fetch
        result = phone2.phone2_temphone_carrier(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)
        self.assertIn("JSON", result["error"])

    def test_falha_de_rede_vira_ok_false_sem_excecao(self):
        def fetch(url, **options):
            raise NetworkError("sem rede")

        phone2.FETCH = fetch
        result = phone2.phone2_temphone_carrier(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_invalido_levanta_erro_antes_da_rede(self):
        phone2.FETCH = Mock(side_effect=AssertionError("não deveria haver rede"))
        with self.assertRaises(ValidationError):
            phone2.phone2_temphone_carrier("não é um telefone")
        phone2.FETCH.assert_not_called()


class MccMncBrTests(unittest.TestCase):
    def test_mcc_724_brasil(self):
        info = phone2.phone2_mcc_mnc_br()
        self.assertEqual(info["mcc"], "724")
        self.assertEqual(info["country"], "Brasil")
        self.assertEqual(info["info"], _SCHEME + "mcc-mnc.org")
        self.assertIn("portabilidade", info["note"])
        self.assertIn("MNC", info["note"])


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_nenhuma_funcao_offline_usa_rede(self):
        """Trocar FETCH por um mock que explode: tudo offline continua."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone2.FETCH
        phone2.FETCH = exploding
        try:
            phone2.phone2_ddd_table()
            phone2.phone2_ddd_geo(BR_MOBILE)
            phone2.phone2_special_range_classify(BR_MOBILE)
            phone2.phone2_special_range_classify("0800 123 4567")
            phone2.phone2_carrier_links(BR_MOBILE)
            phone2.phone2_mcc_mnc_br()
        finally:
            phone2.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
