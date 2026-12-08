"""Testes do grupo G3 (telefone) da expansão OSINT.

Fixtures sintéticas em memória, sem rede ao vivo: as funções do módulo
são offline e o ``FETCH`` do módulo é trocado por um mock que explode se
for chamado, para provar que nenhuma requisição acontece.
"""

import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone as phone

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_MOBILE_DIGITS = "5511987654321"
BR_LANDLINE = "(11) 3456-7890"
BR_RIO_MOBILE = "21999887766"
US_NUMBER = "+1 212 555 0123"
UK_LONDON = "+44 20 7946 0958"
UK_MOBILE = "+44 7911 123456"

# Links esperados, montados por concatenação como no módulo.
_SCHEME = "https:" + "//"
_WA = "wa" + ".me"
_TG = "t" + ".me"
_SG = "signal" + ".me"


def _links(digits, e164):
    return {
        "whatsapp": _SCHEME + _WA + "/" + digits,
        "telegram": _SCHEME + _TG + "/" + digits,
        "signal": _SCHEME + _SG + "/#p/" + e164,
        "tel": "tel:" + e164,
    }


class NormalizeE164Tests(unittest.TestCase):
    def test_nacional_com_formatacao(self):
        self.assertEqual(phone.normalize_e164("(11) 98765-4321"), "+5511987654321")

    def test_so_digitos(self):
        self.assertEqual(phone.normalize_e164("11987654321"), "+5511987654321")

    def test_internacional_com_mais(self):
        self.assertEqual(phone.normalize_e164(BR_MOBILE), "+5511987654321")

    def test_internacional_com_00(self):
        self.assertEqual(phone.normalize_e164("0055 11 98765-4321"), "+5511987654321")

    def test_prefixo_tel(self):
        self.assertEqual(phone.normalize_e164("tel:+5511987654321"), "+5511987654321")

    def test_fixo_br(self):
        self.assertEqual(phone.normalize_e164(BR_LANDLINE), "+551134567890")

    def test_zero_de_tronco(self):
        self.assertEqual(phone.normalize_e164("011 98765-4321"), "+5511987654321")

    def test_outro_pais(self):
        self.assertEqual(phone.normalize_e164(US_NUMBER), "+12125550123")
        self.assertEqual(phone.normalize_e164(UK_LONDON), "+442079460958")

    def test_default_region_us(self):
        self.assertEqual(phone.normalize_e164("2125550123", default_region="US"), "+12125550123")

    def test_vazio_rejeitado(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("")

    def test_letras_rejeitadas(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("11 98765-ABCD")

    def test_nao_texto_rejeitado(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164(11987654321)

    def test_ddd_invalido(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("(00) 98765-4321")

    def test_codigo_pais_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("+999 123456789")

    def test_0800_sem_e164(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("0800 123 4567")

    def test_celular_9_digitos_sem_9(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("(11) 88765-4321")

    def test_regiao_desconhecida(self):
        with self.assertRaises(ValidationError):
            phone.normalize_e164("11987654321", default_region="XX")


class CountryInfoTests(unittest.TestCase):
    def test_brasil_com_ddd_e_uf(self):
        info = phone.phone_country_info(BR_MOBILE)
        self.assertEqual(info["country"], "Brasil")
        self.assertEqual(info["country_code"], "55")
        self.assertEqual(info["area_code"], "11")
        self.assertEqual(info["national_number"], "11987654321")
        self.assertEqual(info["e164"], "+5511987654321")
        self.assertEqual(info["state"], "SP")
        self.assertEqual(info["state_name"], "São Paulo")

    def test_rio(self):
        info = phone.phone_country_info(BR_RIO_MOBILE)
        self.assertEqual(info["area_code"], "21")
        self.assertEqual(info["state"], "RJ")
        self.assertEqual(info["region"], "Rio de Janeiro e região metropolitana")

    def test_nanp_area_code(self):
        info = phone.phone_country_info(US_NUMBER)
        self.assertEqual(info["country_code"], "1")
        self.assertEqual(info["area_code"], "212")
        self.assertIn("EUA", info["country"])

    def test_reino_unido_sem_area_code(self):
        info = phone.phone_country_info(UK_LONDON)
        self.assertEqual(info["country"], "Reino Unido")
        self.assertIsNone(info["area_code"])

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_country_info("não é um telefone")


class TypeClassifyTests(unittest.TestCase):
    def test_celular_br(self):
        result = phone.phone_type_classify(BR_MOBILE)
        self.assertEqual(result["type"], "mobile")
        self.assertGreaterEqual(result["confidence"], 0.9)

    def test_fixo_br(self):
        result = phone.phone_type_classify(BR_LANDLINE)
        self.assertEqual(result["type"], "landline")

    def test_celular_antigo_br(self):
        result = phone.phone_type_classify("(11) 8765-4321")
        self.assertEqual(result["type"], "mobile")
        self.assertLess(result["confidence"], 0.9)

    def test_gratuito_nanp(self):
        result = phone.phone_type_classify("+1 800 555 0123")
        self.assertEqual(result["type"], "non_geographic")

    def test_nanp_comum_desconhecido(self):
        result = phone.phone_type_classify(US_NUMBER)
        self.assertEqual(result["type"], "unknown")

    def test_celular_uk(self):
        self.assertEqual(phone.phone_type_classify(UK_MOBILE)["type"], "mobile")

    def test_fixo_uk(self):
        self.assertEqual(phone.phone_type_classify(UK_LONDON)["type"], "landline")

    def test_voip_uk(self):
        self.assertEqual(phone.phone_type_classify("+44 56 1234 5678")["type"], "voip")


class CarrierPrefixTests(unittest.TestCase):
    def test_vivo_faixa_99(self):
        result = phone.phone_carrier_prefix("(11) 99991-2345")
        self.assertEqual(result["carrier"], "Vivo")
        self.assertEqual(result["range"], "(11) 999xx-xxxx")
        self.assertTrue(result["portable"])

    def test_tim_faixa_98(self):
        self.assertEqual(phone.phone_carrier_prefix("(11) 99876-5432")["carrier"], "TIM")

    def test_claro_faixa_97(self):
        self.assertEqual(phone.phone_carrier_prefix("(21) 99765-4321")["carrier"], "Claro")

    def test_oi_faixa_95(self):
        self.assertEqual(phone.phone_carrier_prefix("(31) 99555-1234")["carrier"], "Oi")

    def test_faixa_sem_operadora(self):
        result = phone.phone_carrier_prefix(BR_MOBILE)
        self.assertIsNone(result["carrier"])
        self.assertIn("reason", result)

    def test_fixo_sem_operadora(self):
        result = phone.phone_carrier_prefix(BR_LANDLINE)
        self.assertIsNone(result["carrier"])

    def test_fora_do_brasil_sem_operadora(self):
        result = phone.phone_carrier_prefix(US_NUMBER)
        self.assertIsNone(result["carrier"])


class LinkBuildersTests(unittest.TestCase):
    def test_links_br(self):
        links = phone.phone_link_builders(BR_MOBILE)
        self.assertEqual(links, _links(BR_MOBILE_DIGITS, "+5511987654321"))

    def test_links_us(self):
        links = phone.phone_link_builders(US_NUMBER)
        self.assertEqual(links["whatsapp"], _SCHEME + _WA + "/12125550123")
        self.assertEqual(links["tel"], "tel:+12125550123")

    def test_links_aceitam_formato_nacional(self):
        links = phone.phone_link_builders("11987654321")
        self.assertEqual(links["telegram"], _SCHEME + _TG + "/" + BR_MOBILE_DIGITS)

    def test_links_invalidos_levantam_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_link_builders("0800 123 4567")


class FormatNationalTests(unittest.TestCase):
    def test_celular_br(self):
        self.assertEqual(phone.phone_format_national(BR_MOBILE), "(11) 98765-4321")

    def test_fixo_br(self):
        self.assertEqual(phone.phone_format_national(BR_LANDLINE), "(11) 3456-7890")

    def test_nanp(self):
        self.assertEqual(phone.phone_format_national(US_NUMBER), "(212) 555-0123")

    def test_londres(self):
        self.assertEqual(phone.phone_format_national(UK_LONDON), "020 7946 0958")

    def test_celular_uk(self):
        self.assertEqual(phone.phone_format_national(UK_MOBILE), "07911 123456")

    def test_generico(self):
        self.assertEqual(phone.phone_format_national("+351 912 345 678"), "+351 912 345 678")

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_format_national("123")


class ValidPossibleTests(unittest.TestCase):
    def test_celular_br_possivel(self):
        result = phone.phone_valid_possible(BR_MOBILE)
        self.assertTrue(result["possible"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["e164"], "+5511987654321")
        self.assertEqual(result["country_code"], "55")

    def test_fixo_br_possivel(self):
        self.assertTrue(phone.phone_valid_possible(BR_LANDLINE)["possible"])

    def test_us_possivel(self):
        self.assertTrue(phone.phone_valid_possible(US_NUMBER)["possible"])

    def test_texto_invalido(self):
        result = phone.phone_valid_possible("não é um telefone")
        self.assertFalse(result["possible"])
        self.assertIsNone(result["e164"])
        self.assertTrue(result["reasons"])

    def test_curto_demais(self):
        result = phone.phone_valid_possible("12345")
        self.assertFalse(result["possible"])

    def test_digitos_repetidos(self):
        result = phone.phone_valid_possible("+55 11 99999-9999")
        self.assertFalse(result["possible"])
        self.assertTrue(any("iguais" in reason for reason in result["reasons"]))

    def test_nanp_area_code_zero(self):
        result = phone.phone_valid_possible("+1 012 555 0123")
        self.assertFalse(result["possible"])

    def test_nao_texto_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_valid_possible(None)


class SearchLinksTests(unittest.TestCase):
    def test_tres_buscadores_tres_formatos(self):
        links = phone.phone_search_links(BR_MOBILE)
        self.assertEqual(len(links), 9)
        for engine in ("google", "bing", "duckduckgo"):
            for label in ("formatado", "digitos", "e164"):
                url = links[f"{engine}_{label}"]
                self.assertTrue(url.startswith("https://"), url)
                self.assertIn("%22", url, url)
        self.assertIn("11987654321", links["google_digitos"])
        self.assertIn("5511987654321", links["google_e164"])
        self.assertIn("google", links["google_formatado"])

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_search_links("abc")


class CompanyLookupTests(unittest.TestCase):
    def test_br_aplica_e_explica_limite(self):
        info = phone.phone_company_lookup(BR_MOBILE)
        self.assertTrue(info["applies"])
        self.assertTrue(info["url"].endswith("qualempresameligou.com.br"))
        self.assertIn("CNPJ", info["returns"])
        self.assertIn("CPF", info["returns"])

    def test_fora_br_nao_aplica(self):
        info = phone.phone_company_lookup(US_NUMBER)
        self.assertFalse(info["applies"])
        self.assertIn("Brasil", info["reason"])


class OwnerHintsTests(unittest.TestCase):
    def test_agrega_tudo_com_limites(self):
        hints = phone.phone_owner_hints(BR_MOBILE)
        self.assertEqual(hints["e164"], "+5511987654321")
        for key in ("valid", "type", "country", "carrier", "search_links",
                    "messenger_links", "company_lookup", "name_paths", "hard_limit"):
            self.assertIn(key, hints)
        self.assertEqual(len(hints["name_paths"]), 5)
        for path in hints["name_paths"]:
            self.assertIn("path", path)
            self.assertIn("reveals", path)
            self.assertIn("limit", path)
        self.assertIn("LGPD", hints["hard_limit"])
        self.assertEqual(len(hints["search_links"]), 9)


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone.FETCH, net.fetch)

    def test_nenhuma_funcao_usa_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone.FETCH
        phone.FETCH = exploding
        try:
            phone.normalize_e164(BR_MOBILE)
            phone.phone_country_info(BR_MOBILE)
            phone.phone_type_classify(BR_MOBILE)
            phone.phone_carrier_prefix(BR_MOBILE)
            phone.phone_link_builders(BR_MOBILE)
            phone.phone_format_national(BR_MOBILE)
            phone.phone_valid_possible(BR_MOBILE)
            phone.phone_search_links(BR_MOBILE)
            phone.phone_company_lookup(BR_MOBILE)
            phone.phone_owner_hints(BR_MOBILE)
        finally:
            phone.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        source = open(phone.__file__, encoding="utf-8").read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
