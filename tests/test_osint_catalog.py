"""Testes do catálogo das funções novas de OSINT (expansão 2026-12-06)."""

import unittest

from garbage_intel.modules import osint_catalog


class CatalogTests(unittest.TestCase):
    def test_quinze_grupos(self):
        self.assertEqual(len(osint_catalog.GROUPS), 15)

    def test_cento_e_cinquenta_e_duas_funcoes(self):
        self.assertEqual(len(osint_catalog.NEW_OSINT_FUNCTIONS), 152)
        self.assertEqual(len(osint_catalog.list_new_functions()), 152)

    def test_toda_funcao_do_catalogo_existe_no_modulo(self):
        for group, (module, names) in osint_catalog.GROUPS.items():
            for name in names:
                with self.subTest(group=group, name=name):
                    self.assertTrue(callable(getattr(module, name, None)))

    def test_sem_nomes_duplicados(self):
        names = [item["name"] for item in osint_catalog.list_new_functions()]
        self.assertEqual(len(names), len(set(names)))

    def test_get_function(self):
        func = osint_catalog.get_function("cidr_contains")
        self.assertTrue(callable(func))
        self.assertTrue(func("192.168.0.0/24", "192.168.0.5"))
        self.assertIsNone(osint_catalog.get_function("nao_existe"))

    def test_listagem_traz_grupo_e_modulo(self):
        item = next(
            i for i in osint_catalog.list_new_functions() if i["name"] == "parse_soa"
        )
        self.assertEqual(item["group"], "dns")
        self.assertEqual(item["module"], "garbage_intel.modules.osint_dns")


if __name__ == "__main__":
    unittest.main()
