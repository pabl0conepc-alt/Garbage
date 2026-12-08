"""Testes do agregador osint_phone2_aggregator (telefone, grupo G3).

Fixtures sintéticas em memória, sem rede ao vivo: o agregador é 100%
offline — só chama as funções offline dos 6 módulos phone2 + o
phone_owner_hints de osint_phone. As funções de rede (FETCH) aparecem
apenas listadas em ``network_sources`` e nunca são executadas: isso é
provado com um FETCH mockado que explode em todos os módulos.
"""

import unittest
from collections import Counter
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    osint_phone as phone,
    osint_phone2_aggregator as phone2,
    osint_phone2_carrier as carrier,
    osint_phone2_company as company,
    osint_phone2_messaging as messaging,
    osint_phone2_reverse as reverse,
    osint_phone2_search as search,
    osint_phone2_social as social,
)

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_MOBILE_E164 = "+5511987654321"
BR_LANDLINE = "(11) 3456-7890"
US_NUMBER = "+1 212 555 0123"

EXPECTED_MODULES = {
    "osint_phone",
    "osint_phone2_search",
    "osint_phone2_reverse",
    "osint_phone2_messaging",
    "osint_phone2_company",
    "osint_phone2_social",
    "osint_phone2_carrier",
}

EXPECTED_NETWORK_FUNCTIONS = {
    "phone2_qwant_search",
    "phone2_grep_app_search",
    "phone2_telegram_public_preview",
    "phone2_cnpj_ws_lookup",
    "phone2_opencnpj_lookup",
    "phone2_bluesky_search",
    "phone2_temphone_carrier",
}

HARD_LIMIT = (
    "nenhuma fonte pública sem chave devolve o dono de uma linha pessoal "
    "(CPF) no Brasil (LGPD, Lei 13.709/2018)"
)


class SourceInventoryTests(unittest.TestCase):
    def test_estrutura_de_cada_entrada(self):
        inventory = phone2.phone2_source_inventory()
        self.assertIsInstance(inventory, list)
        self.assertGreater(len(inventory), 100)
        for entry in inventory:
            self.assertEqual(
                set(entry),
                {"name", "module", "kind", "reveals", "needs_key", "limit"},
                entry,
            )
            self.assertIsInstance(entry["name"], str)
            self.assertTrue(entry["name"])
            self.assertIn(entry["module"], EXPECTED_MODULES)
            self.assertIn(entry["kind"], ("offline", "network"))
            self.assertIs(entry["needs_key"], False)
            self.assertTrue(entry["reveals"])
            self.assertTrue(entry["limit"])

    def test_cobre_os_6_modulos_mais_osint_phone(self):
        inventory = phone2.phone2_source_inventory()
        modules = {entry["module"] for entry in inventory}
        self.assertEqual(modules, EXPECTED_MODULES)

    def test_total_bate_com_a_soma_por_modulo(self):
        inventory = phone2.phone2_source_inventory()
        per_module = Counter(entry["module"] for entry in inventory)
        self.assertEqual(sum(per_module.values()), len(inventory))
        # Mínimos por módulo: cada função dos 6 módulos + base expandida.
        self.assertGreaterEqual(per_module["osint_phone2_search"], 40)
        self.assertGreaterEqual(per_module["osint_phone2_social"], 40)
        self.assertEqual(per_module["osint_phone2_reverse"], 18)
        self.assertGreaterEqual(per_module["osint_phone2_messaging"], 15)
        self.assertGreaterEqual(per_module["osint_phone2_company"], 8)
        self.assertGreaterEqual(per_module["osint_phone2_carrier"], 10)
        self.assertGreaterEqual(per_module["osint_phone"], 10)

    def test_sete_entradas_de_rede_e_resto_offline(self):
        inventory = phone2.phone2_source_inventory()
        kinds = Counter(entry["kind"] for entry in inventory)
        self.assertEqual(kinds["network"], 7)
        self.assertEqual(kinds["offline"] + kinds["network"], len(inventory))
        network_modules = {
            entry["module"] for entry in inventory if entry["kind"] == "network"
        }
        self.assertEqual(
            network_modules,
            {
                "osint_phone2_search",
                "osint_phone2_messaging",
                "osint_phone2_company",
                "osint_phone2_social",
                "osint_phone2_carrier",
            },
        )

    def test_cada_motor_de_busca_e_uma_entrada(self):
        inventory = phone2.phone2_source_inventory()
        engines = {
            entry["name"]
            for entry in inventory
            if entry["module"] == "osint_phone2_search"
            and entry["name"].startswith("buscador:")
        }
        self.assertEqual(len(engines), 12)
        for name in ("yandex", "brave", "qwant", "searxng"):
            self.assertTrue(
                any(name in entry for entry in engines), name
            )

    def test_cada_diretorio_reverso_e_uma_entrada(self):
        inventory = phone2.phone2_source_inventory()
        reverse_names = {
            entry["name"]
            for entry in inventory
            if entry["module"] == "osint_phone2_reverse"
        }
        self.assertEqual(reverse_names, set(reverse.phone2_reverse_links(BR_MOBILE)))

    def test_busca_social_32_links(self):
        inventory = phone2.phone2_source_inventory()
        social_search = [
            entry
            for entry in inventory
            if entry["module"] == "osint_phone2_social"
            and entry["name"].startswith(("google_", "bing_"))
        ]
        self.assertEqual(len(social_search), 32)

    def test_sem_nomes_duplicados_no_mesmo_modulo(self):
        inventory = phone2.phone2_source_inventory()
        seen = Counter(
            (entry["module"], entry["name"]) for entry in inventory
        )
        duplicates = [key for key, count in seen.items() if count > 1]
        self.assertEqual(duplicates, [])

    def test_devolve_copia_a_cada_chamada(self):
        first = phone2.phone2_source_inventory()
        first.append({"name": "injetado"})
        second = phone2.phone2_source_inventory()
        self.assertNotIn("injetado", [e["name"] for e in second])


class FullHintsTests(unittest.TestCase):
    def test_chaves_de_topo_e_e164(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        for key in (
            "e164", "base", "variants", "search", "reverse", "messaging",
            "company", "social", "carrier", "network_sources", "counts",
            "hard_limit",
        ):
            self.assertIn(key, result)
        self.assertEqual(result["e164"], BR_MOBILE_E164)
        self.assertEqual(result["hard_limit"], HARD_LIMIT)
        self.assertIn("LGPD", result["hard_limit"])
        self.assertIn("13.709/2018", result["hard_limit"])

    def test_base_e_variantes(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        self.assertEqual(result["base"]["e164"], BR_MOBILE_E164)
        self.assertIn("hard_limit", result["base"])
        self.assertEqual(result["variants"]["e164"], BR_MOBILE_E164)
        self.assertEqual(result["variants"]["national_formatted"], "(11) 98765-4321")
        self.assertEqual(result["variants"]["digits"], "11987654321")

    def test_secao_search(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        search_section = result["search"]
        self.assertEqual(
            set(search_section), {"engines", "dorks", "images", "code", "archives"}
        )
        self.assertEqual(len(search_section["engines"]), 12)
        self.assertEqual(len(search_section["dorks"]), 16)
        self.assertEqual(len(search_section["images"]), 6)
        self.assertEqual(len(search_section["code"]), 4)
        self.assertIn("arquivo_pt", search_section["archives"]["search"])
        # phone2_archive_links precisa de URL: omitido, sem inventar domínio.
        self.assertTrue(search_section["archives"]["links"]["needs_url"])
        self.assertNotIn("wayback_calendar", search_section["archives"]["links"])

    def test_secao_reverse(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        self.assertEqual(set(result["reverse"]), {"links", "directory", "spam"})
        self.assertEqual(len(result["reverse"]["links"]), 18)
        self.assertEqual(len(result["reverse"]["directory"]), 18)
        self.assertEqual(len(result["reverse"]["spam"]), 5)
        self.assertEqual(
            {entry["name"] for entry in result["reverse"]["directory"]},
            set(result["reverse"]["links"]),
        )

    def test_secao_messaging(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        messaging_section = result["messaging"]
        self.assertEqual(
            set(messaging_section),
            {"whatsapp", "telegram", "signal", "viber", "sms", "procedures"},
        )
        self.assertIn("api_send", messaging_section["whatsapp"])
        self.assertIn("number_link", messaging_section["telegram"])
        self.assertIn("app_scheme", messaging_section["signal"])
        self.assertIn("chat", messaging_section["viber"])
        self.assertIn("sms", messaging_section["sms"])
        self.assertEqual(len(messaging_section["procedures"]), 7)

    def test_secao_company(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        company_section = result["company"]
        self.assertEqual(company_section["e164"], BR_MOBILE_E164)
        self.assertIn("abr", company_section)
        self.assertIn("LGPD", company_section["hard_limit"])
        self.assertIn("Qual Empresa Me Ligou", company_section["company_lookup_note"])

    def test_secao_social(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        social_section = result["social"]
        self.assertEqual(
            set(social_section), {"search_links", "native_links", "ad_library"}
        )
        self.assertEqual(len(social_section["search_links"]), 32)
        self.assertEqual(len(social_section["native_links"]), 6)
        self.assertIn("facebook.com/ads/library", social_section["ad_library"]["url"])

    def test_secao_carrier(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        carrier_section = result["carrier"]
        self.assertEqual(
            set(carrier_section), {"ddd_geo", "special_range", "links", "mcc_mnc"}
        )
        self.assertEqual(carrier_section["ddd_geo"]["state"], "SP")
        self.assertEqual(carrier_section["special_range"]["kind"], "mobile")
        self.assertIn("abr_consulta", carrier_section["links"])
        self.assertEqual(carrier_section["mcc_mnc"]["mcc"], "724")

    def test_network_sources_sao_7_e_nao_executadas(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        network = result["network_sources"]
        self.assertEqual(len(network), 7)
        self.assertEqual(
            {entry["function"] for entry in network},
            EXPECTED_NETWORK_FUNCTIONS,
        )
        for entry in network:
            self.assertEqual(
                set(entry), {"function", "url_template", "returns"}, entry
            )
            self.assertTrue(entry["url_template"].startswith("https://"))
            self.assertTrue(entry["returns"])

    def test_counts(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        counts = result["counts"]
        self.assertEqual(set(counts), {"sources_total", "offline_links", "network_sources"})
        self.assertEqual(counts["sources_total"], len(phone2.phone2_source_inventory()))
        self.assertGreater(counts["sources_total"], 100)
        self.assertEqual(counts["network_sources"], 7)
        self.assertEqual(
            counts["offline_links"], counts["sources_total"] - counts["network_sources"]
        )

    def test_entradas_que_exigem_insumo_extra(self):
        result = phone2.phone2_full_hints(BR_MOBILE)
        pending = {
            entry["function"]: entry
            for entry in result["requires_input"]
        }
        self.assertIn("phone2_cnpj_links", pending)
        self.assertIn("Qual Empresa Me Ligou", pending["phone2_cnpj_links"]["note"])
        self.assertIn("phone2_profile_pivots", pending)
        self.assertIn("username", pending["phone2_profile_pivots"]["note"])
        self.assertIn("phone2_archive_links", pending)
        self.assertTrue(pending["phone2_archive_links"]["needs_url"])

    def test_numero_americano_funciona(self):
        result = phone2.phone2_full_hints(US_NUMBER)
        self.assertEqual(result["e164"], "+12125550123")
        self.assertIn("reason", result["carrier"]["ddd_geo"])
        self.assertEqual(result["carrier"]["special_range"]["kind"], "regular")

    def test_numero_invalido_levanta_erro(self):
        for bad in ("", "abc", "123", "0800 123 4567", "(00) 98765-4321"):
            with self.assertRaises(ValidationError, msg=bad):
                phone2.phone2_full_hints(bad)

    def test_numero_invalido_no_inventario_nao_existe(self):
        # O inventário não depende de número: é a mesma lista sempre.
        self.assertEqual(
            phone2.phone2_source_inventory(), phone2.phone2_source_inventory()
        )


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_nenhuma_funcao_usa_rede(self):
        """FETCH que explode em todos os módulos: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        modules = (phone, search, reverse, messaging, company, social, carrier, phone2)
        olds = [mod.FETCH for mod in modules]
        try:
            for mod in modules:
                mod.FETCH = exploding
            phone2.phone2_source_inventory()
            phone2.phone2_full_hints(BR_MOBILE)
            phone2.phone2_full_hints(US_NUMBER)
            phone2.phone2_full_hints(BR_LANDLINE)
        finally:
            for mod, old in zip(modules, olds):
                mod.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
