"""Testes ELINT — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: as funções recebem um fetcher falso que
devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_elint as elint
from garbage_intel.net import FetchResult


def _response(
    payload,
    status: int = 200,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers={}, body=body,
        sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


def _text_response(
    text: str,
    status: int = 200,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url, final_url=url, status=status, headers={},
        body=text.encode("utf-8"), sha256="0" * 64, address="127.0.0.1",
        elapsed_ms=1,
    )


def _fake_fetcher_factory(routes: dict[str, object]):
    """Stub de FETCH que responde por substring da URL."""

    def fake(url: str, **kwargs):
        for needle, payload in routes.items():
            if needle in url:
                if isinstance(payload, FetchResult):
                    return payload
                if isinstance(payload, str):
                    return _text_response(payload, url=url)
                return _response(payload, url=url)
        return _response({}, status=404, url=url)

    return fake


_FCC_LICENSES = {
    "Licenses": {
        "License": [
            {"callsign": "K1ABC", "licenseID": "L1234567",
             "licName": "Teste Radio Ltda", "licStatus": "Active",
             "serviceDesc": "Amateur", "serviceCode": "HA",
             "grantDate": "2020-01-01", "expiredDate": "2030-01-01",
             "frn": "0001234567", "entityType": "Corporation",
             "frequency": 146.52, "location": "Boston, MA"},
            {"callsign": "K1ABC", "licenseID": "L1234568",
             "licName": "Teste Radio Ltda", "licStatus": "Active",
             "serviceDesc": "Amateur", "serviceCode": "HA",
             "grantDate": "2020-01-01", "expiredDate": "2030-01-01",
             "frn": "0001234567", "entityType": "Corporation",
             "frequency": 440.0, "location": "Boston, MA"},
        ]
    }
}

_ASR_HTML = """
<table>
<tr><td>1234567</td><td>Torre Teste SA</td><td>42.3601</td><td>-71.0589</td><td>100.5</td></tr>
<tr><td>7654321</td><td>Outra Torre SA</td><td>42.3700</td><td>-71.0600</td><td>80.0</td></tr>
</table>
"""

_FCCID_HTML = """
<html><h1>2AC-XYZ123</h1><table>
<tr><td>Grantee</td><td>Teste Eletrônica Ltda</td></tr>
<tr><td>Frequency</td><td>2400-2483.5 MHz</td></tr>
<tr><td>Equipment Class</td><td>DTS - Digital Transmission System</td></tr>
<tr><td>Product</td><td>Roteador Wi-Fi Teste</td></tr>
</table></html>
"""

_TABLE_HTML = """
<table>
<tr><th>Nome</th><th>Detalhe</th><th>Extra</th></tr>
<tr><td>Item Um</td><td>Detalhe Um</td><td>Extra Um</td></tr>
<tr><td>Item Dois</td><td>Detalhe Dois</td><td>Extra Dois</td></tr>
</table>
"""

_SIGIDWIKI_SEARCH = {
    "query": {"search": [
        {"title": "STANAG 4285", "pageid": 101,
         "snippet": "Modo <b>STANAG 4285</b> em HF"},
        {"title": "MIL-STD-188-110A", "pageid": 102,
         "snippet": "Modo militar <b>HF</b>"},
    ]}
}

_SIGIDWIKI_UNID = {
    "query": {"categorymembers": [
        {"title": "Unidentified 1234", "pageid": 201},
        {"title": "Unidentified 5678", "pageid": 202},
    ]}
}

_KINGOFSAT_HTML = """
<table>
<tr><td>11.7</td><td>H</td><td>27500</td><td>3/4</td><td>DVB-S2</td></tr>
<tr><td>12.1</td><td>V</td><td>30000</td><td>5/6</td><td>DVB-S</td></tr>
</table>
"""

_CARTORADIO_JSON = {
    "results": [
        {"fields": {"id_station": "FR-1", "operateur": "Orange",
                    "type_emetteur": "4G", "adresse": "1 rue Teste",
                    "commune": "Paris"},
         "geometry": {"type": "Point", "coordinates": [2.35, 48.86]}},
    ]
}

_BEACONDB_JSON = {
    "location": {"lat": -22.9, "lng": -43.2},
    "accuracy": 120.5,
}

_RADIOCELLS_CSV = (
    "mcc,mnc,lac,cellid,lat,lon,range\n"
    "724,31,1001,12345,-22.9,-43.2,1500\n"
    "724,31,1001,12346,-22.91,-43.21,1200\n"
)


class TestFcc(unittest.TestCase):
    def test_license_by_callsign(self):
        fetcher = _fake_fetcher_factory({"basicSearch": _FCC_LICENSES})
        result = elint.elint_fcc_license_by_callsign("K1ABC", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["licenses"][0]["licensee"], "Teste Radio Ltda")

    def test_license_by_callsign_not_found(self):
        fetcher = _fake_fetcher_factory(
            {"basicSearch": {"Licenses": {"License": []}}}
        )
        result = elint.elint_fcc_license_by_callsign("K9ZZZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_license_by_callsign_invalid(self):
        with self.assertRaises(ValidationError):
            elint.elint_fcc_license_by_callsign("!!")

    def test_license_search_service_filter(self):
        fetcher = _fake_fetcher_factory({"basicSearch": _FCC_LICENSES})
        result = elint.elint_fcc_license_search(
            "Teste", service="Amateur", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        result2 = elint.elint_fcc_license_search(
            "Teste", service="Broadcast", fetcher=fetcher
        )
        self.assertEqual(result2["count"], 0)

    def test_license_by_frequency_exact(self):
        fetcher = _fake_fetcher_factory({"basicSearch": _FCC_LICENSES})
        result = elint.elint_fcc_license_by_frequency(146.52, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_license_by_frequency_geo(self):
        fetcher = _fake_fetcher_factory({"geosearch": _FCC_LICENSES})
        result = elint.elint_fcc_license_by_frequency(
            146.52, lat=42.36, lon=-71.05, radius_km=50, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_tower_by_asr(self):
        fetcher = _fake_fetcher_factory({"asrRegistrationSearch": _ASR_HTML})
        result = elint.elint_fcc_tower_by_asr("1234567", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["tower"]["owner"], "Torre Teste SA")
        self.assertEqual(result["tower"]["height_m"], 100.5)

    def test_tower_by_asr_invalid(self):
        with self.assertRaises(ValidationError):
            elint.elint_fcc_tower_by_asr("123")

    def test_tower_near(self):
        fetcher = _fake_fetcher_factory({"asrRegistrationSearch": _ASR_HTML})
        result = elint.elint_fcc_tower_near(
            42.36, -71.05, radius_km=10, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertLess(result["towers"][0]["distance_km"], 2.0)

    def test_fcc_id_lookup(self):
        fetcher = _fake_fetcher_factory({"fccid.io": _FCCID_HTML})
        result = elint.elint_fcc_id_lookup("2AC-XYZ123", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["grantee"], "Teste Eletrônica Ltda")
        self.assertIn("2400", result["frequencies"])

    def test_fcc_id_invalid(self):
        with self.assertRaises(ValidationError):
            elint.elint_fcc_id_lookup("SEM-TRACO-ERRADO!")


class TestAnatelOfcomEfis(unittest.TestCase):
    def test_mosaico_product_search(self):
        fetcher = _fake_fetcher_factory({"mosaico": _TABLE_HTML})
        result = elint.elint_anatel_mosaico_product_search(
            "Roteador", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["products"][0]["product"], "Item Um")

    def test_mosaico_no_data(self):
        fetcher = _fake_fetcher_factory({"mosaico": "<html></html>"})
        result = elint.elint_anatel_mosaico_product_search(
            "Nada", fetcher=fetcher
        )
        self.assertFalse(result["ok"])

    def test_coverage_by_municipality(self):
        fetcher = _fake_fetcher_factory({"mosaico": _TABLE_HTML})
        result = elint.elint_anatel_coverage_by_municipality(
            "São Gonçalo", "RJ", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["uf"], "RJ")
        self.assertEqual(result["count"], 2)

    def test_coverage_bad_uf(self):
        with self.assertRaises(ValidationError):
            elint.elint_anatel_coverage_by_municipality("São Gonçalo", "Rio")

    def test_pdff_lookup(self):
        result = elint.elint_anatel_frequency_plan_lookup(3500.0)
        self.assertTrue(result["found"])
        self.assertIn("5G", result["service"])
        result2 = elint.elint_anatel_frequency_plan_lookup(98.0)
        self.assertTrue(result2["found"])
        self.assertIn("FM", result2["service"])

    def test_pdff_not_found(self):
        result = elint.elint_anatel_frequency_plan_lookup(0.005)
        self.assertFalse(result["found"])

    def test_ofcom_license_search(self):
        fetcher = _fake_fetcher_factory({"ofcom.org.uk": _TABLE_HTML})
        result = elint.elint_ofcom_license_search("Orange", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_ofcom_allocation(self):
        result = elint.elint_ofcom_allocation_lookup(3600.0)
        self.assertTrue(result["found"])
        self.assertIn("5G", result["allocation"])

    def test_efis_allocation(self):
        fetcher = _fake_fetcher_factory({"efis.cept.org": _TABLE_HTML})
        result = elint.elint_efis_allocation_search(3600.0, "DE", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["country"], "DE")

    def test_efis_compare(self):
        fetcher = _fake_fetcher_factory({"efis.cept.org": _TABLE_HTML})
        result = elint.elint_efis_compare_allocations(
            3600.0, "DE", "FR", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["identical"])

    def test_efis_bad_country(self):
        with self.assertRaises(ValidationError):
            elint.elint_efis_allocation_search(3600.0, "Alemanha")


class TestOtherRegistries(unittest.TestCase):
    def test_acma_license_search(self):
        fetcher = _fake_fetcher_factory({"acma.gov.au": _TABLE_HTML})
        result = elint.elint_acma_license_search("Telstra", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_ised_license_search(self):
        fetcher = _fake_fetcher_factory({"sms-sgs": _TABLE_HTML})
        result = elint.elint_ised_license_search("Rogers", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_bnetza_lookup(self):
        table = """
        <table><tr><td>3400-3800</td><td>Mobilfunk 5G</td><td>NR</td></tr></table>
        """
        fetcher = _fake_fetcher_factory({"bundesnetzagentur": table})
        result = elint.elint_bnetza_frequency_plan_lookup(3600.0, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["usage"], "Mobilfunk 5G")

    def test_bnetza_not_found(self):
        fetcher = _fake_fetcher_factory({"bundesnetzagentur": "<html></html>"})
        result = elint.elint_bnetza_frequency_plan_lookup(3600.0, fetcher=fetcher)
        self.assertFalse(result["ok"])

    def test_traficom_lookup(self):
        table = """
        <table><tr><td>3400-3800</td><td>Mobile 5G</td><td>NR</td></tr></table>
        """
        fetcher = _fake_fetcher_factory({"traficom.fi": table})
        result = elint.elint_traficom_allocation_lookup(3600.0, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])

    def test_cartoradio_near(self):
        fetcher = _fake_fetcher_factory({"data.anfr.fr": _CARTORADIO_JSON})
        result = elint.elint_cartoradio_stations_near(
            48.86, 2.35, radius_km=5, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["operator"], "Orange")

    def test_antennasearch_near(self):
        fetcher = _fake_fetcher_factory({"antennasearch.com": _TABLE_HTML})
        result = elint.elint_antennasearch_towers_near(
            42.36, -71.05, radius_km=5, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)


class TestSigidwikiOffline(unittest.TestCase):
    def test_sigidwiki_search(self):
        fetcher = _fake_fetcher_factory({"api.php": _SIGIDWIKI_SEARCH})
        result = elint.elint_sigidwiki_signal_search("STANAG", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["signals"][0]["title"], "STANAG 4285")

    def test_sigidwiki_by_frequency(self):
        fetcher = _fake_fetcher_factory({"api.php": _SIGIDWIKI_SEARCH})
        result = elint.elint_sigidwiki_signal_by_frequency(
            14.1, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["frequency_mhz"], 14.1)

    def test_sigidwiki_unidentified(self):
        fetcher = _fake_fetcher_factory({"api.php": _SIGIDWIKI_UNID})
        result = elint.elint_sigidwiki_unidentified_list(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_band_classify(self):
        self.assertEqual(elint.elint_signal_band_classify(14.1)["band"], "HF")
        self.assertEqual(elint.elint_signal_band_classify(146.52)["band"], "VHF")
        self.assertEqual(elint.elint_signal_band_classify(2400.0)["band"], "UHF")
        self.assertEqual(elint.elint_signal_band_classify(0.06)["band"], "LF")

    def test_wavelength_convert(self):
        result = elint.elint_frequency_wavelength_convert(146.52)
        self.assertTrue(result["ok"])
        self.assertAlmostEqual(result["wavelength_m"], 2.046, places=2)
        self.assertEqual(result["band"], "VHF")

    def test_band_allocate(self):
        result = elint.elint_frequency_band_allocate(14.1)
        self.assertTrue(result["found"])
        self.assertEqual(result["service"], "Amador")
        result2 = elint.elint_frequency_band_allocate(98.0)
        self.assertEqual(result2["service"], "Radiodifusão (FM)")

    def test_band_allocate_bad_region(self):
        with self.assertRaises(ValidationError):
            elint.elint_frequency_band_allocate(14.1, itu_region="4")

    def test_mcc_mnc_lookup(self):
        result = elint.elint_mcc_mnc_lookup("724", "31")
        self.assertTrue(result["found"])
        self.assertEqual(result["country"], "Brasil")
        self.assertEqual(result["operator"], "Oi")
        result2 = elint.elint_mcc_mnc_lookup("310", "410")
        self.assertEqual(result2["operator"], "AT&T")

    def test_mcc_mnc_not_found(self):
        result = elint.elint_mcc_mnc_lookup("999", "99")
        self.assertFalse(result["found"])

    def test_cell_id_decode(self):
        result = elint.elint_cell_id_decode("724", "31", 1001, 12345)
        self.assertTrue(result["ok"])
        self.assertEqual(result["country"], "Brasil")
        self.assertEqual(result["cell_global_id"], "724-31-1001-12345")

    def test_cell_id_decode_bad_lac(self):
        with self.assertRaises(ValidationError):
            elint.elint_cell_id_decode("724", "31", 70000, 12345)


class TestWirelessSat(unittest.TestCase):
    def test_radioreference_search(self):
        fetcher = _fake_fetcher_factory({"radioreference.com": _TABLE_HTML})
        result = elint.elint_radioreference_frequency_search(
            "polícia", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_beacondb_bssid(self):
        fetcher = _fake_fetcher_factory({"beacondb.net": _BEACONDB_JSON})
        result = elint.elint_beacondb_network_search(
            bssid="AA:BB:CC:DD:EE:FF", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["latitude"], -22.9)

    def test_beacondb_not_found(self):
        fetcher = _fake_fetcher_factory({"beacondb.net": {}})
        result = elint.elint_beacondb_network_search(
            bssid="AA:BB:CC:DD:EE:FF", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_beacondb_bad_bssid(self):
        with self.assertRaises(ValidationError):
            elint.elint_beacondb_network_search(bssid="não-é-bssid")

    def test_beacondb_cell(self):
        fetcher = _fake_fetcher_factory({"beacondb.net": _BEACONDB_JSON})
        result = elint.elint_beacondb_network_search(
            mcc="724", mnc="31", lac=1001, cid=12345, fetcher=fetcher
        )
        self.assertTrue(result["found"])

    def test_cellmapper_url(self):
        result = elint.elint_cellmapper_tower_url(
            "724", "31", 1001, 12345, lat=-22.9, lon=-43.2
        )
        self.assertTrue(result["ok"])
        self.assertIn("cellmapper.net/map", result["url"])
        self.assertIn("MCC=724", result["url"])
        self.assertIn("MNC=31", result["url"])

    def test_radiocells_lookup(self):
        result = elint.elint_radiocells_cell_lookup(
            "724", "31", 1001, 12345, dataset=_RADIOCELLS_CSV
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["latitude"], -22.9)

    def test_radiocells_not_found(self):
        result = elint.elint_radiocells_cell_lookup(
            "724", "31", 1001, 99999, dataset=_RADIOCELLS_CSV
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_radiocells_no_dataset(self):
        with self.assertRaises(ValidationError):
            elint.elint_radiocells_cell_lookup("724", "31", 1001, 12345)

    def test_kingofsat_search(self):
        fetcher = _fake_fetcher_factory({"kingofsat.net": _KINGOFSAT_HTML})
        result = elint.elint_satellite_transponder_search(
            "Star One D2", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["transponders"][0]["frequency_ghz"], 11.7)

    def test_transponder_by_frequency(self):
        fetcher = _fake_fetcher_factory({"kingofsat.net": _KINGOFSAT_HTML})
        result = elint.elint_satellite_transponder_by_frequency(
            11.7, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["band"], "Ku")

    def test_satbeams_url(self):
        result = elint.elint_satbeams_footprint_url("Star One D2", beam="Brasil")
        self.assertTrue(result["ok"])
        self.assertIn("satbeams.com/footprints", result["url"])
        self.assertIn("Star+One+D2", result["url"])

    def test_lyngsat_search(self):
        fetcher = _fake_fetcher_factory({"lyngsat.com": _KINGOFSAT_HTML})
        result = elint.elint_lyngsat_satellite_search("Star One D2", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_sources_registry(self):
        self.assertIn("fcc_uls", elint.SOURCES)
        self.assertFalse(elint.SOURCES["fcc_uls"]["needs_key"])
        self.assertIn(
            "elint_fcc_license_by_callsign",
            elint.SOURCES["fcc_uls"]["functions"],
        )


if __name__ == "__main__":
    unittest.main()
