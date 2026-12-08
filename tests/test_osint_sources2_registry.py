"""Testes do registro central das fontes OSINT da segunda onda.

Confere a agregação dos 17 módulos ``osint_sources2_<área>``: contagem
de entradas, normalização do esquema (a chave ``nome`` do módulo
Brasil), resolução da colisão ``lens`` e consistência entre o
``SOURCES`` de cada módulo e o seu ``__all__``. Sem rede ao vivo.
"""

from __future__ import annotations

import unittest

from garbage_intel.modules import osint_sources2_registry as registry


class RegistryTestCase(unittest.TestCase):
    """Agregação das 125 entradas do registro da segunda onda."""

    def test_total_entries(self):
        self.assertEqual(len(registry.SOURCES), 125)
        self.assertEqual(len(registry.list_sources()), 125)

    def test_modules(self):
        self.assertEqual(len(registry.MODULES), 17)
        by_module = registry.list_sources_by_module()
        self.assertEqual(len(by_module), 17)
        total = sum(len(keys) for keys in by_module.values())
        self.assertEqual(total, 125)

    def test_collision_lens(self):
        self.assertEqual(
            registry.COLLISIONS, {"decentralized_lens": "lens"}
        )
        patents = registry.get_source("lens")
        self.assertIsNotNone(patents)
        self.assertEqual(patents["module"], "patents")
        lens = registry.get_source("decentralized_lens")
        self.assertIsNotNone(lens)
        self.assertEqual(lens["module"], "decentralized")
        self.assertNotEqual(patents["url"], lens["url"])

    def test_brasil_normalized(self):
        senado = registry.get_source("senado")
        self.assertIsNotNone(senado)
        self.assertEqual(senado["module"], "brasil")
        self.assertIn("name", senado)
        self.assertNotIn("nome", senado)
        adm = registry.get_source("senado-adm")
        self.assertIsNotNone(adm)
        self.assertEqual(adm["module"], "brasil")

    def test_canonical_schema(self):
        for item in registry.list_sources():
            self.assertIn("source_key", item)
            self.assertIn("name", item)
            self.assertIn("module", item)
            self.assertIn("url", item)
            self.assertIn("needs_key", item)
            self.assertIn("free_tier", item)
            self.assertIn("functions", item)
            self.assertTrue(item["name"])
            self.assertTrue(item["url"])
            self.assertTrue(item["functions"])
            self.assertIsInstance(item["needs_key"], bool)

    def test_sources_match_all(self):
        """Cada função listada em SOURCES existe no __all__ do módulo."""
        total = 0
        for area, module in registry.MODULES.items():
            listed = set()
            for entry in module.SOURCES.values():
                listed.update(entry.get("functions", []))
            self.assertEqual(
                listed, set(module.__all__), f"módulo {area}"
            )
            total += len(listed)
        self.assertEqual(total, 361)

    def test_get_source_by_name(self):
        found = registry.get_source("CoinGecko")
        self.assertIsNotNone(found)
        self.assertEqual(found["source_key"], "coingecko")
        self.assertIsNone(registry.get_source("não existe"))
        self.assertIsNone(registry.get_source(""))
        self.assertIsNone(registry.get_source(None))

    def test_not_linked_not_in_registry(self):
        self.assertIsNone(registry.get_source("relays_publicos_nostr"))
        self.assertNotIn("relays_publicos_nostr", registry.SOURCES)


if __name__ == "__main__":
    unittest.main()
