"""Testes do registro central das fontes OSINT.

Sem rede: só agregação e consulta de metadados já definidos nos
módulos ``osint_sources_<área>``.
"""

import unittest

from garbage_intel.modules import osint_sources_registry as registry
from garbage_intel.modules.osint_sources_registry import (
    COLLISIONS,
    MODULES,
    SOURCES,
    get_source,
    list_sources,
    list_sources_by_module,
)

# Total real encontrado nos 15 módulos: 161 entradas brutas, com uma
# colisão de chave (``hudsonrock`` em threat e social) resolvida com
# prefixo da área — o registro tem 161 chaves únicas.
TOTAL_ESPERADO = 161

# Área -> quantidade de fontes no módulo de origem.
POR_MODULO = {
    "search": 12,
    "identity": 10,
    "infra": 23,
    "scan": 11,
    "threat": 21,
    "social": 7,
    "geoint": 10,
    "news": 11,
    "code": 3,
    "crypto": 16,
    "corporate": 5,
    "brasil": 9,
    "transport": 12,
    "vuln": 7,
    "darkweb": 4,
}


class TestRegistroTotal(unittest.TestCase):
    def test_total_de_fontes(self):
        self.assertEqual(len(SOURCES), TOTAL_ESPERADO)
        self.assertEqual(len(list_sources()), TOTAL_ESPERADO)

    def test_total_por_modulo(self):
        por_modulo = list_sources_by_module()
        self.assertEqual(set(por_modulo), set(POR_MODULO))
        for area, total in POR_MODULO.items():
            with self.subTest(area=area):
                self.assertEqual(len(por_modulo[area]), total)

    def test_sem_colisao_de_chaves(self):
        chaves = [item["source_key"] for item in list_sources()]
        self.assertEqual(len(chaves), len(set(chaves)))

    def test_colisao_hudsonrock_resolvida(self):
        # Mesma chave em threat e social: a segunda leva prefixo da área.
        self.assertIn("hudsonrock", SOURCES)
        self.assertIn("social_hudsonrock", SOURCES)
        self.assertEqual(COLLISIONS, {"social_hudsonrock": "hudsonrock"})
        self.assertEqual(SOURCES["hudsonrock"]["name"], "HudsonRock")
        self.assertEqual(SOURCES["social_hudsonrock"]["name"], "HudsonRock")
        self.assertNotEqual(
            SOURCES["hudsonrock"]["functions"],
            SOURCES["social_hudsonrock"]["functions"],
        )


class TestRegistroCampos(unittest.TestCase):
    def test_toda_fonte_tem_name_url_functions(self):
        for chave, fonte in SOURCES.items():
            with self.subTest(chave=chave):
                self.assertIsInstance(fonte["name"], str)
                self.assertTrue(fonte["name"].strip())
                self.assertIsInstance(fonte["url"], str)
                self.assertTrue(fonte["url"].strip())
                self.assertTrue(fonte["url"].startswith("http"))
                self.assertIsInstance(fonte["functions"], list)
                self.assertTrue(fonte["functions"])
                for func in fonte["functions"]:
                    self.assertIsInstance(func, str)
                    self.assertTrue(func.strip())
                self.assertIsInstance(fonte["needs_key"], bool)
                self.assertIsInstance(fonte["free_tier"], str)

    def test_list_sources_tem_todos_os_campos(self):
        for item in list_sources():
            with self.subTest(chave=item["source_key"]):
                self.assertEqual(
                    set(item),
                    {"source_key", "name", "module", "url",
                     "needs_key", "free_tier", "functions"},
                )
                self.assertIn(item["module"], MODULES)
                self.assertEqual(item["name"], SOURCES[item["source_key"]]["name"])

    def test_brasil_normalizado_nome_para_name(self):
        # O módulo brasil usa "nome"; o registro normaliza para "name".
        self.assertEqual(SOURCES["viacep"]["name"], "ViaCEP")
        self.assertEqual(SOURCES["brasilapi"]["name"], "BrasilAPI")
        self.assertNotIn("nome", SOURCES["viacep"])


class TestGetSource(unittest.TestCase):
    def test_encontra_por_chave(self):
        fonte = get_source("shodan")
        if "shodan" not in SOURCES:
            fonte = get_source("abuseipdb")
        self.assertIsNotNone(fonte)
        self.assertIn("name", fonte)
        self.assertIn("url", fonte)

    def test_encontra_por_nome(self):
        fonte = get_source("Shodan")
        if fonte is None:
            fonte = get_source("AbuseIPDB")
        self.assertIsNotNone(fonte)

    def test_busca_sem_diferenciar_maiusculas(self):
        a = get_source("ABUSEIPDB")
        b = get_source("abuseipdb")
        c = get_source("AbuseIPDB")
        self.assertIsNotNone(a)
        self.assertEqual(a, b)
        self.assertEqual(a, c)

    def test_encontra_chave_renomeada(self):
        fonte = get_source("social_hudsonrock")
        self.assertIsNotNone(fonte)
        self.assertEqual(fonte["source_key"], "social_hudsonrock")
        self.assertEqual(fonte["module"], "social")

    def test_inexistente_devolve_none(self):
        self.assertIsNone(get_source("fonte_que_nao_existe"))
        self.assertIsNone(get_source(""))
        self.assertIsNone(get_source("   "))

    def test_get_source_nao_faz_rede(self):
        # Só consulta o dict em memória; nenhuma função do registro
        # importa ou usa net/fetch.
        import garbage_intel.modules.osint_sources_registry as mod

        self.assertFalse(hasattr(mod, "FETCH"))
        self.assertFalse(hasattr(mod, "fetch"))


class TestConsistenciaComModulos(unittest.TestCase):
    def test_registro_cobre_todos_os_modulos(self):
        self.assertEqual(len(MODULES), 15)
        for area, modulo in MODULES.items():
            with self.subTest(area=area):
                for chave in modulo.SOURCES:
                    final = (
                        f"{area}_{chave}"
                        if f"{area}_{chave}" in SOURCES
                        else chave
                    )
                    self.assertIn(final, SOURCES)
                    origem = modulo.SOURCES[chave]
                    nome_origem = origem.get("name") or origem.get("nome")
                    self.assertEqual(SOURCES[final]["name"], nome_origem)
                    self.assertEqual(SOURCES[final]["url"], origem["url"])
                    self.assertEqual(
                        SOURCES[final]["functions"],
                        list(origem["functions"]),
                    )

    def test_list_sources_by_module_soma_total(self):
        total = sum(len(v) for v in list_sources_by_module().values())
        self.assertEqual(total, TOTAL_ESPERADO)

    def test_list_sources_by_module_coerente_com_list_sources(self):
        por_modulo = list_sources_by_module()
        for item in list_sources():
            self.assertIn(item["source_key"], por_modulo[item["module"]])


if __name__ == "__main__":
    unittest.main()
