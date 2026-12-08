"""Testes de xint_osint_env — meio ambiente.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_env as env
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


_GBIF_MATCH = {
    "matchType": "EXACT",
    "usageKey": 123456,
    "canonicalName": "Panthera onca",
    "scientificName": "Panthera onca (Linnaeus, 1758)",
    "kingdom": "Animalia",
    "status": "ACCEPTED",
    "confidence": 99,
}

_GBIF_OCC = {
    "count": 1,
    "results": [
        {
            "decimalLatitude": -22.9,
            "decimalLongitude": -43.2,
            "eventDate": "2024-05-01",
            "datasetKey": "dataset-1",
            "countryCode": "BR",
        }
    ],
}

_INAT_OBS = {
    "total_results": 1,
    "results": [
        {
            "geojson": {"coordinates": [-43.2, -22.9]},
            "observed_on": "2024-05-01",
            "photos": [{"url": "https://exemplo.test/foto.jpg"}],
            "quality_grade": "research",
        }
    ],
}

_INAT_TAXA = {
    "results": [
        {
            "id": 123,
            "name": "Panthera onca",
            "rank": "species",
            "ancestors": [{"name": "Panthera"}, {"name": "Felidae"}],
            "preferred_common_name": "Onça-pintada",
            "default_photo": {"medium_url": "https://exemplo.test/taxon.jpg"},
        }
    ]
}

_OBIS = {
    "total": 1,
    "results": [
        {
            "decimalLatitude": -23.0,
            "decimalLongitude": -42.0,
            "depth": 15.5,
            "eventDate": "2023-01-10",
        }
    ],
}

_WORMS = [
    {
        "AphiaID": 123,
        "scientificname": "Thunnus albacares",
        "rank": "Species",
        "valid_name": "Thunnus albacares",
    }
]

_WORMS_SYN = [{"scientificname": "Thunnus albacares sinônimo"}]

_ITIS = {
    "scientificNames": [
        {"tsn": "12345", "combinedName": "Panthera onca", "kingdomName": "Animalia"}
    ]
}

_ITIS_HIER = {
    "hierarchyList": [
        {"rankName": "Kingdom", "taxonName": "Animalia"},
        {"rankName": "Species", "taxonName": "Panthera onca"},
    ]
}

_COL = {
    "total": 1,
    "result": [
        {
            "id": "col-1",
            "name": {"scientificName": "Panthera onca", "rank": "species"},
            "status": "accepted",
        }
    ],
}

_EONET = {
    "events": [
        {
            "id": "EONET_1",
            "title": "Incêndio de teste",
            "categories": [{"title": "Wildfires"}],
            "geometry": [{"type": "Point", "coordinates": [-43.0, -22.0]}],
        }
    ]
}

_EPA = {
    "Results": {
        "Facilities": [
            {
                "FacName": "Fábrica Teste",
                "FacQtrsWithNC": 2,
                "FacInspections5Yrs": 5,
                "FacCity": "Testville",
                "FacState": "TX",
            }
        ]
    }
}

_CKAN_IBAMA = {
    "result": {
        "results": [
            {"resources": [{"format": "CSV", "url": "https://dados.gov.br/ibama/autos.csv"}]}
        ]
    }
}

_IBAMA_CSV = (
    "numero_auto;nome_infrator;data_auto;valor_multa;uf\n"
    "12345;Infrator Teste;2024-01-15;50000;RJ\n"
    "67890;Outro;2024-02-01;10000;SP\n"
).encode("utf-8")

_DETER_WFS = {
    "type": "FeatureCollection",
    "features": [
        {
            "properties": {
                "view_date": "2026-12-01",
                "area": 12.5,
                "municipality": "Município Teste",
                "state": "PA",
                "classname": "DESMATAMENTO_CR",
            }
        }
    ],
}

_PRODES_WFS = {
    "type": "FeatureCollection",
    "features": [
        {"properties": {"state": "PA", "area_km": 100.0, "year": 2024}},
        {"properties": {"state": "PA", "area_km": 50.0, "year": 2024}},
        {"properties": {"state": "AM", "area_km": 80.0, "year": 2024}},
    ],
}

_QUEIMADAS = {
    "focos": [
        {"data": "2026-12-01", "municipio": "Município Teste", "satelite": "AQUA", "uf": "RJ"}
    ]
}


class GbifTest(unittest.TestCase):
    """Espécie e ocorrências no GBIF."""

    def test_match_ok(self):
        stub = _RouteStub({"api.gbif.org/v1/species/match": _result(body=_json_body(_GBIF_MATCH))})
        out = env.osint_env_gbif_species_match("Panthera onca", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["especie"]["chave"], 123456)
        self.assertEqual(out["especie"]["reino"], "Animalia")

    def test_match_nao_encontrado(self):
        stub = _RouteStub({
            "api.gbif.org/v1/species/match": _result(body=_json_body({"matchType": "NONE"})),
        })
        out = env.osint_env_gbif_species_match("Inexistente", fetcher=stub)
        self.assertFalse(out["ok"])

    def test_occurrences_ok(self):
        stub = _RouteStub({
            "species/match": _result(body=_json_body(_GBIF_MATCH)),
            "occurrence/search": _result(body=_json_body(_GBIF_OCC)),
        })
        out = env.osint_env_gbif_occurrences("Panthera onca", pais="BR", ano=2024, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["ocorrencias"][0]["latitude"], -22.9)
        self.assertIn("taxonKey=123456", stub.calls[1]["url"])

    def test_occurrences_pais_invalido(self):
        with self.assertRaises(ValidationError):
            env.osint_env_gbif_occurrences("Panthera onca", pais="BRA")


class InatTest(unittest.TestCase):
    """Observações e táxons no iNaturalist."""

    def test_observations_ok(self):
        stub = _RouteStub({"api.inaturalist.org/v1/observations": _result(body=_json_body(_INAT_OBS))})
        out = env.osint_env_inat_observations("Panthera onca", lugar="Rio de Janeiro", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["observacoes"][0]["longitude"], -43.2)
        self.assertEqual(out["observacoes"][0]["grau"], "research")

    def test_taxa_ok(self):
        stub = _RouteStub({"api.inaturalist.org/v1/taxa": _result(body=_json_body(_INAT_TAXA))})
        out = env.osint_env_inat_taxa("Panthera onca", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["taxon"]["id"], 123)
        self.assertEqual(out["taxon"]["ancestrais"], ["Panthera", "Felidae"])
        self.assertEqual(out["taxon"]["nomes_comuns"], "Onça-pintada")

    def test_taxa_nao_encontrado(self):
        stub = _RouteStub({"api.inaturalist.org/v1/taxa": _result(body=_json_body({"results": []}))})
        out = env.osint_env_inat_taxa("Inexistente", fetcher=stub)
        self.assertFalse(out["ok"])


class ObisTest(unittest.TestCase):
    """Ocorrências marinhas no OBIS."""

    def test_occurrences_ok(self):
        stub = _RouteStub({"api.obis.org": _result(body=_json_body(_OBIS))})
        out = env.osint_env_obis_occurrences("Thunnus albacares", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["ocorrencias"][0]["profundidade_m"], 15.5)

    def test_occurrences_area_ok(self):
        stub = _RouteStub({"api.obis.org": _result(body=_json_body(_OBIS))})
        out = env.osint_env_obis_occurrences("Thunnus albacares", latitude=-23.0, longitude=-42.0, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertIn("geometry=POLYGON", stub.calls[0]["url"])

    def test_occurrences_meia_coordenada(self):
        with self.assertRaises(ValidationError):
            env.osint_env_obis_occurrences("Thunnus albacares", latitude=-23.0)


class WormsTest(unittest.TestCase):
    """Táxon marinho no WoRMS."""

    def test_taxon_ok(self):
        stub = _RouteStub({
            "AphiaRecordsByName": _result(body=_json_body(_WORMS)),
            "AphiaSynonymsByAphiaID": _result(body=_json_body(_WORMS_SYN)),
        })
        out = env.osint_env_worms_taxon("Thunnus albacares", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["taxon"]["aphia_id"], 123)
        self.assertEqual(out["taxon"]["sinonimos"], ["Thunnus albacares sinônimo"])


class ItisTest(unittest.TestCase):
    """Táxon no ITIS."""

    def test_taxon_ok(self):
        stub = _RouteStub({
            "searchByScientificName": _result(body=_json_body(_ITIS)),
            "getFullHierarchyFromTSN": _result(body=_json_body(_ITIS_HIER)),
        })
        out = env.osint_env_itis_taxon("Panthera onca", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["taxon"]["tsn"], 12345)
        self.assertEqual(len(out["taxon"]["hierarquia"]), 2)


class ColTest(unittest.TestCase):
    """Busca no Catalogue of Life."""

    def test_search_ok(self):
        stub = _RouteStub({"api.catalogueoflife.org": _result(body=_json_body(_COL))})
        out = env.osint_env_col_search("Panthera onca", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["resultados"][0]["nome"], "Panthera onca")
        self.assertEqual(out["resultados"][0]["status"], "accepted")


class EonetTest(unittest.TestCase):
    """Eventos naturais no EONET."""

    def test_events_ok(self):
        stub = _RouteStub({"eonet.gsfc.nasa.gov": _result(body=_json_body(_EONET))})
        out = env.osint_env_eonet_events("wildfires", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["eventos"][0]["titulo"], "Incêndio de teste")
        self.assertEqual(out["eventos"][0]["categoria"], "Wildfires")

    def test_categoria_invalida(self):
        with self.assertRaises(ValidationError):
            env.osint_env_eonet_events("meteoros")


class EpaTest(unittest.TestCase):
    """Instalações no EPA ECHO."""

    def test_facility_ok(self):
        stub = _RouteStub({"echodata.epa.gov": _result(body=_json_body(_EPA))})
        out = env.osint_env_epa_echo_facility("Fábrica Teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["instalacoes"][0]["nome"], "Fábrica Teste")
        self.assertEqual(out["instalacoes"][0]["violacoes"], 2)
        self.assertEqual(out["instalacoes"][0]["inspecoes"], 5)


class IbamaTest(unittest.TestCase):
    """Autos de infração do IBAMA."""

    def test_infracao_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_IBAMA)),
            "autos.csv": _result(body=_IBAMA_CSV),
        })
        out = env.osint_env_ibama_infracao_search("Infrator Teste", uf="RJ", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["autos"][0]["valor"], 50000)

    def test_infracao_uf_invalida(self):
        with self.assertRaises(ValidationError):
            env.osint_env_ibama_infracao_search("x", uf="RJ1")


class TerrabrasilisTest(unittest.TestCase):
    """Alertas DETER e taxas PRODES."""

    def test_deter_ok(self):
        stub = _RouteStub({"terrabrasilis.dpi.inpe.br": _result(body=_json_body(_DETER_WFS))})
        out = env.osint_env_terrabrasilis_deter("2026-12-01", "2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["alertas"][0]["area_ha"], 12.5)
        self.assertEqual(out["alertas"][0]["municipio"], "Município Teste")
        self.assertIn("deter%3Adeter_amz", stub.calls[0]["url"])

    def test_prodes_ok(self):
        stub = _RouteStub({"terrabrasilis.dpi.inpe.br": _result(body=_json_body(_PRODES_WFS))})
        out = env.osint_env_terrabrasilis_prodes(2024, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["taxas"]), 2)
        self.assertEqual(out["taxas"][0]["estado"], "AM")
        self.assertEqual(out["taxas"][1]["area_km2"], 150.0)

    def test_deter_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            env.osint_env_terrabrasilis_deter("2026-12-07", "2026-12-01")


class QueimadasTest(unittest.TestCase):
    """Focos de queimada do INPE."""

    def test_focos_ok(self):
        stub = _RouteStub({"queimadas.dgi.inpe.br": _result(body=_json_body(_QUEIMADAS))})
        out = env.osint_env_queimadas_focos("RJ", "2026-12-01", "2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["focos"][0]["satelite"], "AQUA")
        self.assertIn("estado=RJ", stub.calls[0]["url"])

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = env.osint_env_col_search("x", fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
