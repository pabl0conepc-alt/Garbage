"""Testes de xint_osint_energy — energia.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_energy as energy
from garbage_intel.net import FetchResult, NetworkError


def _result(status: int = 200, body: bytes = b"{}", headers: dict | None = None) -> FetchResult:
    """Monta um FetchResult sintético."""
    return FetchResult(
        url="https://exemplo.test/",
        final_url="https://exemplo.test/",
        status=status,
        headers=headers or {},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _json_body(payload) -> bytes:
    """Serializa um payload JSON para bytes."""
    return json.dumps(payload).encode("utf-8")


class _RouteStub:
    """Stub de fetcher: escolhe a resposta pela substring da URL."""

    def __init__(self, routes: dict[str, FetchResult]):
        self.routes = routes
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        for needle, result in self.routes.items():
            if needle in url:
                return result
        raise AssertionError(f"URL sem fixture: {url}")


_PVGIS_MONTHLY = {
    "outputs": {
        "monthly": {
            "fixed": [
                {"month": 1, "H(i)_m": 150.5, "E_m": 120.3},
                {"month": 2, "H(i)_m": 160.0, "E_m": 128.0},
            ]
        }
    }
}

_PVGIS_HOURLY = {
    "outputs": {
        "hourly": [
            {"time": "20260101:0000", "G(i)": 0.0, "P": 0.0},
            {"time": "20260101:1200", "G(i)": 800.0, "P": 750.0},
            {"time": "20260201:1200", "G(i)": 900.0, "P": 850.0},
        ]
    }
}

_CKAN = {
    "result": {
        "results": [
            {"resources": [{"format": "CSV", "url": "https://dados.ons.org.br/dataset.csv"}]}
        ]
    }
}

_CKAN_DADOS_GOV = {
    "result": {
        "results": [
            {"resources": [{"format": "CSV", "url": "https://dados.gov.br/dataset.csv"}]}
        ]
    }
}

_ONS_CARGA_CSV = (
    "subsistema;data;carga_mw\n"
    "SE;2026-12-01;45000\n"
    "S;2026-12-01;12000\n"
).encode("utf-8")

_ONS_GERACAO_CSV = (
    "usina;data;carga_geracao_mw\n"
    "Itaipu;2026-12-01 10:00;8000\n"
    "Itaipu;2026-12-01 11:00;8100\n"
).encode("utf-8")

_ANEEL_CSV = (
    "municipio;ano;dec;fec;conjunto\n"
    "São Gonçalo;2023;8.5;4.2;Conjunto SG\n"
).encode("utf-8")

_CCEE_CSV = (
    "submercado;data;pld\n"
    "SE;2026-12-01;250.5\n"
    "SE;2026-12-02;260.0\n"
    "S;2026-12-01;240.0\n"
).encode("utf-8")

_UK_INTENSITY = {
    "data": [
        {
            "intensity": {"forecast": 120, "index": "moderate"},
            "generationmix": [
                {"fuel": "wind", "perc": 30.0},
                {"fuel": "gas", "perc": 40.0},
            ],
        }
    ]
}

_UK_REGIONAL = {
    "data": [
        {
            "shortname": "London",
            "intensity": {"forecast": 150, "index": "moderate"},
            "generationmix": [{"fuel": "gas", "perc": 50.0}],
        }
    ]
}

_ENERGY_CHARTS = {
    "unix_seconds": [1767225600, 1767229200],
    "production_types": [
        {"name": "Wind onshore", "data": [1000.0, 1100.0]},
        {"name": "Solar", "data": [0.0, 500.0]},
    ],
}

_EIA_CSV = (
    "UTC Time at End of Hour,Balancing Authority,Net Generation (MW) from All Sources,Demand (MW)\n"
    "2026-01-01T01:00:00Z,CISO,20000,18000\n"
    "2026-01-01T02:00:00Z,CISO,21000,19000\n"
    "2026-01-01T01:00:00Z,ERCOT,30000,29000\n"
).encode("utf-8")


class PvgisTest(unittest.TestCase):
    """Recurso solar mensal e série horária no PVGIS."""

    def test_monthly_ok(self):
        stub = _RouteStub({"re.jrc.ec.europa.eu": _result(body=_json_body(_PVGIS_MONTHLY))})
        out = energy.osint_energy_pvgis_monthly(-22.8, -43.0, 2.0, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["meses"]), 2)
        self.assertEqual(out["meses"][0]["producao_kwh"], 120.3)
        self.assertIn("peakpower=2.0", stub.calls[0]["url"])

    def test_hourly_ok(self):
        stub = _RouteStub({"re.jrc.ec.europa.eu": _result(body=_json_body(_PVGIS_HOURLY))})
        out = energy.osint_energy_pvgis_hourly(-22.8, -43.0, "2026-01", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["horas"]), 2)
        self.assertEqual(out["horas"][1]["producao_w"], 750.0)

    def test_mes_invalido(self):
        with self.assertRaises(ValidationError):
            energy.osint_energy_pvgis_hourly(0, 0, "2026/01")

    def test_latlon_invalida(self):
        with self.assertRaises(ValidationError):
            energy.osint_energy_pvgis_monthly(100, 0)


class OnsTest(unittest.TestCase):
    """Carga e geração de usina no ONS."""

    def test_carga_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN)),
            "dataset.csv": _result(body=_ONS_CARGA_CSV),
        })
        out = energy.osint_energy_ons_carga("SE", "2026-12-01", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["carga"]), 1)
        self.assertEqual(out["carga"][0]["carga_mw"], 45000)

    def test_carga_subsistema_invalido(self):
        with self.assertRaises(ValidationError):
            energy.osint_energy_ons_carga("XX", "2026-12-01")

    def test_geracao_usina_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN)),
            "dataset.csv": _result(body=_ONS_GERACAO_CSV),
        })
        out = energy.osint_energy_ons_geracao_usina("Itaipu", "2026-12-01", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["geracao"]), 2)
        self.assertEqual(out["geracao"][0]["geracao_mw"], 8000)


class AneelTest(unittest.TestCase):
    """DEC/FEC da ANEEL."""

    def test_continuidade_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_DADOS_GOV)),
            "dataset.csv": _result(body=_ANEEL_CSV),
        })
        out = energy.osint_energy_aneel_continuidade("São Gonçalo", 2023, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["continuidade"]["dec"], 8.5)
        self.assertEqual(out["continuidade"]["fec"], 4.2)
        self.assertEqual(out["continuidade"]["conjunto"], "Conjunto SG")

    def test_continuidade_sem_registro(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_DADOS_GOV)),
            "dataset.csv": _result(body=_ANEEL_CSV),
        })
        out = energy.osint_energy_aneel_continuidade("Inexistente", 2023, fetcher=stub)
        self.assertFalse(out["ok"])


class CceeTest(unittest.TestCase):
    """PLD da CCEE."""

    def test_pld_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_DADOS_GOV)),
            "dataset.csv": _result(body=_CCEE_CSV),
        })
        out = energy.osint_energy_ccee_pld("SE", "2026-12-01", "2026-12-02", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["pld"]), 2)
        self.assertEqual(out["pld"][0]["pld"], 250.5)

    def test_pld_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            energy.osint_energy_ccee_pld("SE", "2026-12-02", "2026-12-01")


class UkCarbonTest(unittest.TestCase):
    """Intensidade de carbono do Reino Unido."""

    def test_nacional_ok(self):
        stub = _RouteStub({"api.carbonintensity.org.uk/intensity": _result(body=_json_body(_UK_INTENSITY))})
        out = energy.osint_energy_uk_carbon_intensity(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["carbono"]["indice"], "moderate")
        self.assertEqual(out["carbono"]["combustiveis"]["wind"], 30.0)

    def test_regiao_ok(self):
        stub = _RouteStub({"api.carbonintensity.org.uk/regional": _result(body=_json_body(_UK_REGIONAL))})
        out = energy.osint_energy_uk_carbon_intensity("London", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["carbono"]["regiao"], "London")
        self.assertEqual(out["carbono"]["valor"], 150)

    def test_regiao_inexistente(self):
        stub = _RouteStub({"api.carbonintensity.org.uk/regional": _result(body=_json_body(_UK_REGIONAL))})
        out = energy.osint_energy_uk_carbon_intensity("Nowhere", fetcher=stub)
        self.assertFalse(out["ok"])


class EnergyChartsTest(unittest.TestCase):
    """Geração por fonte no Energy Charts."""

    def test_generation_ok(self):
        stub = _RouteStub({"api.energy-charts.info": _result(body=_json_body(_ENERGY_CHARTS))})
        out = energy.osint_energy_energy_charts_generation("DE", "2026-01-01", "2026-01-02", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["geracao"]), 4)
        self.assertEqual(out["geracao"][0]["fonte"], "Wind onshore")
        self.assertEqual(out["geracao"][0]["mw"], 1000.0)
        self.assertIn("country=de", stub.calls[0]["url"])

    def test_pais_invalido(self):
        with self.assertRaises(ValidationError):
            energy.osint_energy_energy_charts_generation("DEU", "2026-01-01", "2026-01-02")


class EiaTest(unittest.TestCase):
    """Balanço horário do EIA-930."""

    def test_balance_ok(self):
        stub = _RouteStub({"eia.gov": _result(body=_EIA_CSV)})
        out = energy.osint_energy_eia930_balance("CISO", "2026-01", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["balanco"]), 2)
        self.assertEqual(out["balanco"][0]["geracao_mw"], 20000)
        self.assertEqual(out["balanco"][0]["demanda_mw"], 18000)
        self.assertIn("EIA930_BALANCE_2026_Jan_Jun.csv", stub.calls[0]["url"])

    def test_balance_segundo_semestre(self):
        stub = _RouteStub({"eia.gov": _result(body=_EIA_CSV)})
        out = energy.osint_energy_eia930_balance("CISO", "2026-09", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertIn("EIA930_BALANCE_2026_Jul_Dec.csv", stub.calls[0]["url"])

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = energy.osint_energy_pvgis_monthly(0, 0, fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
