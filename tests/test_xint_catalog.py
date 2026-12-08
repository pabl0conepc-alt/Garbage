"""Testes do catálogo central *INT (xint_catalog).

Verifica que o catálogo cobre exatamente as 1081 funções implementadas
dos 29 módulos ``xint_*`` (manifesto: 1086; 5 puladas com motivo
documentado em ``SKIPPED_FUNCTIONS``), que ``get_function`` resolve
amostras de cada disciplina e que as 5 puladas NÃO estão no catálogo.
Nenhum teste faz rede.
"""

from __future__ import annotations

import ast
import glob
import json
import os
import unittest

from garbage_intel.modules import xint_catalog as catalog

MANIFEST_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "workspace",
    "garbeige-funcoes", "xint", "xint-manifest.json",
)
# Caminho absoluto de reserva (o clone vive em ~/workspace/garbeige-work).
MANIFEST_FALLBACK = os.path.expanduser(
    "~/workspace/garbeige-funcoes/xint/xint-manifest.json"
)

SKIPPED = {
    "econint_wto_indicator",
    "econint_wto_services_trade",
    "cybint_fetch_vulnesis_vdb",
    "webint_mlab_data",
    "webint_http_archive_query",
}

# Uma amostra por disciplina (nome, módulo).
SAMPLES = {
    "acint": ("acint_usgs_earthquakes_recent", "xint_acint"),
    "comint": ("comint_aprs_callsign_validate", "xint_comint"),
    "cybint": ("cybint_check_ioc_threatminer", "xint_cybint"),
    "econint": ("econint_wb_indicator", "xint_econint"),
    "elint": ("elint_fcc_license_by_callsign", "xint_elint"),
    "finint": ("finint_ofac_consolidated_check", "xint_finint"),
    "geoint": ("geoint_geocode_photon", "xint_geoint"),
    "humint": ("humint_sessionize_event_all", "xint_humint"),
    "imint": ("imint_earth_search_sentinel2", "xint_imint"),
    "irint": ("irint_firms_hotspot_series", "xint_irint"),
    "legint": ("osint_legal_querido_diario_search", "xint_osint_legal"),
    "masint": ("masint_recent_earthquakes_region", "xint_masint"),
    "medint": ("medint_openfda_drug_label", "xint_medint"),
    "nucint": ("nucint_inis_search", "xint_nucint"),
    "osint": ("osint_patent_wipo_brand_search", "xint_osint_patents"),
    "polint": ("polint_openparliament_bill", "xint_polint"),
    "radint": ("radint_nexrad_stations", "xint_radint"),
    "sigint": ("sigint_adsbone_aircraft_near", "xint_sigint"),
    "socmint": ("socmint_mastodon_trending_tags", "xint_socmint"),
    "techint": ("techint_cve_record_fetch", "xint_techint"),
    "webint": ("webint_lookup_deps_dev", "xint_webint"),
}

EXPECTED_PER_DISCIPLINE = {
    "acint": 31, "comint": 33, "cybint": 66, "econint": 83, "elint": 35,
    "finint": 112, "geoint": 117, "humint": 33, "imint": 67, "irint": 2,
    "legint": 17, "masint": 62, "medint": 18, "nucint": 5, "osint": 85,
    "polint": 4, "radint": 3, "sigint": 82, "socmint": 130,
    "techint": 60, "webint": 36,
}


def _ast_functions() -> dict[str, str]:
    """Nome -> módulo, a partir do AST dos módulos xint_* (fonte da verdade)."""
    base = os.path.join(os.path.dirname(__file__), "..", "garbage_intel", "modules")
    out: dict[str, str] = {}
    for path in sorted(glob.glob(os.path.join(base, "xint_*.py"))):
        module = os.path.splitext(os.path.basename(path))[0]
        if module == "xint_catalog":
            continue  # o próprio catálogo; não é módulo de funções *INT
        tree = ast.parse(open(path, encoding="utf-8").read())
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and not node.name.startswith("_"):
                out[node.name] = module
    return out


class TestXintCatalogCounts(unittest.TestCase):
    def test_total_is_1081(self):
        self.assertEqual(len(catalog.list_all()), 1081)
        self.assertEqual(len(catalog.XINT_FUNCTIONS), 1081)

    def test_no_duplicates(self):
        names = [name for _, _, name in catalog.list_all()]
        self.assertEqual(len(names), len(set(names)))

    def test_counts_per_discipline(self):
        counts: dict[str, int] = {}
        for discipline, _, _ in catalog.list_all():
            counts[discipline] = counts.get(discipline, 0) + 1
        self.assertEqual(counts, EXPECTED_PER_DISCIPLINE)

    def test_matches_ast_of_xint_modules(self):
        ast_funcs = _ast_functions()
        self.assertEqual(len(ast_funcs), 1081)
        self.assertEqual(set(catalog.XINT_FUNCTIONS), set(ast_funcs))

    def test_list_all_matches_index(self):
        for discipline, module, name in catalog.list_all():
            func = catalog.get_function(name)
            self.assertIsNotNone(func, name)
            self.assertEqual(func.__module__, f"garbage_intel.modules.xint_{module}")
            self.assertEqual(func.__name__, name)
            self.assertEqual(
                catalog.GROUPS[discipline][module.removeprefix("xint_")][0].__name__,
                f"garbage_intel.modules.xint_{module}",
            )


class TestXintCatalogGetFunction(unittest.TestCase):
    def test_sample_per_discipline(self):
        for discipline, (name, module) in SAMPLES.items():
            with self.subTest(discipline=discipline):
                func = catalog.get_function(name)
                self.assertIsNotNone(func, name)
                self.assertTrue(callable(func))
                self.assertEqual(func.__name__, name)
                self.assertEqual(func.__module__, f"garbage_intel.modules.{module}")
                entries = [e for e in catalog.list_all() if e[2] == name]
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0][0], discipline)

    def test_unknown_returns_none(self):
        self.assertIsNone(catalog.get_function("nao_existe_nem_no_manifesto"))
        self.assertIsNone(catalog.get_function(""))
        self.assertIsNone(catalog.get_function("xint_inexistente"))


class TestXintCatalogSkipped(unittest.TestCase):
    def test_skipped_not_in_catalog(self):
        for name in SKIPPED:
            with self.subTest(name=name):
                self.assertIsNone(catalog.get_function(name))
                self.assertNotIn(name, catalog.XINT_FUNCTIONS)
                self.assertNotIn(
                    name, [n for _, _, n in catalog.list_all()]
                )

    def test_skipped_documented_with_reason(self):
        self.assertEqual(set(catalog.SKIPPED_FUNCTIONS), SKIPPED)
        for name, reason in catalog.SKIPPED_FUNCTIONS.items():
            self.assertTrue(reason, name)

    def test_skipped_not_in_ast(self):
        ast_funcs = _ast_functions()
        for name in SKIPPED:
            self.assertNotIn(name, ast_funcs)


class TestXintCatalogManifest(unittest.TestCase):
    def test_manifest_reconciliation(self):
        """Manifesto (1086) = catálogo (1081) + 5 puladas, sem extras."""
        path = MANIFEST_PATH if os.path.exists(MANIFEST_PATH) else MANIFEST_FALLBACK
        if not os.path.exists(path):
            self.skipTest(f"manifesto não encontrado em {path}")
        manifest = json.load(open(path, encoding="utf-8"))
        manifest_names = {f["name"] for f in manifest["functions"]}
        self.assertEqual(len(manifest_names), 1086)
        self.assertEqual(
            manifest_names - set(catalog.XINT_FUNCTIONS), SKIPPED
        )
        self.assertEqual(set(catalog.XINT_FUNCTIONS) - manifest_names, set())
        self.assertEqual(len(manifest["sources"]), 454)


if __name__ == "__main__":
    unittest.main()
