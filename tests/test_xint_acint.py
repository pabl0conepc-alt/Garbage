"""Testes ACINT — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: as funções recebem um fetcher falso que
devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_acint as acint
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


_USGS_GEOJSON = {
    "type": "FeatureCollection",
    "features": [
        {
            "type": "Feature",
            "id": "us7000abcd",
            "properties": {
                "mag": 5.4,
                "magType": "mww",
                "place": "100 km ao sul de Teste",
                "time": 1765000000000,
                "status": "reviewed",
                "tsunami": 0,
                "alert": "green",
                "felt": 12,
                "sig": 400,
                "mmi": 5.1,
                "cdi": 4.8,
                "sources": "us",
                "url": "https://example.invalid/quake",
                "detail": "https://example.invalid/detail",
            },
            "geometry": {"type": "Point", "coordinates": [-43.0, -22.9, 10.0]},
        },
        {
            "type": "Feature",
            "id": "us7000efgh",
            "properties": {
                "mag": 3.1,
                "magType": "ml",
                "place": "Perto de Teste",
                "time": 1765000100000,
                "status": "automatic",
                "tsunami": 0,
                "alert": None,
                "felt": None,
                "sig": 100,
                "mmi": None,
                "cdi": None,
                "sources": "us",
                "url": "https://example.invalid/quake2",
                "detail": "https://example.invalid/detail2",
            },
            "geometry": {"type": "Point", "coordinates": [-43.1, -22.8, 5.0]},
        },
    ],
}

_FDSN_JSON = {
    "type": "FeatureCollection",
    "features": [
        {
            "type": "Feature",
            "id": "20261207_000001",
            "properties": {
                "mag": 4.2,
                "magType": "M",
                "flynn_region": "REGIÃO DE TESTE",
                "time": "2026-12-07T00:00:00.000Z",
                "source": "EMSC",
                "url": "https://example.invalid/ev",
            },
            "geometry": {"type": "Point", "coordinates": [10.0, 45.0, 12.0]},
        }
    ],
}

_FDSN_STATION_TEXT = (
    "Network|Station|Latitude|Longitude|Elevation|SiteName|StartTime|EndTime\n"
    "IU|ANMO|34.9459|-106.4572|1820.0|Albuquerque, New Mexico, USA|1995-01-01T00:00:00|2599-12-31T23:59:59\n"
    "AM|R1234|-22.9000|-43.2000|10.0|São Gonçalo, Brasil|2020-01-01T00:00:00|2599-12-31T23:59:59\n"
)

_GVP_ERUPTIONS_HTML = """
<table><tr><td>Etna</td><td>Itália</td><td>2026-11-01</td><td>em curso</td><td>2</td></tr>
<tr><td>Kilauea</td><td>Estados Unidos</td><td>2026-12-01</td><td>em curso</td><td>1</td></tr></table>
"""

_GVP_SEARCH_HTML = """
<table><tr><td><a href="/volcano.cfm?vn=211060">Etna</a></td><td>Itália</td>
<td>Sicília</td><td>Estratovulcão</td><td>2026</td></tr></table>
"""

_NDBC_TXT = """YY  MM DD hh mm WDIR WSPD GST  WVHT   DPD   APD MWD PRES ATMP WTMP DEWP  VIS PTDY  TIDE
yr  mo dy hr mn degT m/s  m/s     m   sec   sec degT hPa  degC degC degC  nmi  hPa   ft
2026 12 07 00 00  90  5.2  7.1  1.8  9.0  7.5  90 1015.2 24.1 25.3 20.0  9.9  0.5  1.2
"""

_NDBC_TABLE = """# station table
41001|NWS|BUOY| |Station Teste|28.0|-80.0|...|...|...|...|...
46001|NWS|BUOY| |Station Dois|34.0|-120.0|...|...|...|...|...
"""

_COOPS_STATIONS = {
    "stations": [
        {"id": "9414290", "name": "San Francisco", "state": "CA",
         "lat": 37.8063, "lng": -122.4659, "type": "tide", "timezone": "PST"},
        {"id": "8727520", "name": "Cedar Key", "state": "FL",
         "lat": 29.1355, "lng": -83.0319, "type": "tide", "timezone": "EST"},
    ]
}

_IGS_HTML = """
<table><tr><td>BRAZ</td><td>Brasilia</td><td>IGS</td><td>-15.947</td><td>-47.877</td></tr>
<tr><td>AREG</td><td>Arequipa</td><td>IGS</td><td>-16.465</td><td>-71.493</td></tr></table>
"""


class TestUsgs(unittest.TestCase):
    def test_recent(self):
        fetcher = _fake_fetcher_factory({"query": _USGS_GEOJSON})
        result = acint.acint_usgs_earthquakes_recent(
            magnitude_min=3.0, days=7, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["earthquakes"][0]["id"], "us7000abcd")
        self.assertEqual(result["earthquakes"][0]["magnitude"], 5.4)
        self.assertEqual(result["earthquakes"][0]["depth_km"], 10.0)

    def test_recent_http_error(self):
        fetcher = _fake_fetcher_factory({})
        result = acint.acint_usgs_earthquakes_recent(fetcher=fetcher)
        self.assertFalse(result["ok"])

    def test_near(self):
        fetcher = _fake_fetcher_factory({"query": _USGS_GEOJSON})
        result = acint.acint_usgs_earthquakes_near(
            -22.9, -43.2, radius_km=100, days=30, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["latitude"], -22.9)

    def test_by_id_found(self):
        fetcher = _fake_fetcher_factory({"query": _USGS_GEOJSON})
        result = acint.acint_usgs_earthquake_by_id("us7000abcd", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["magnitude"], 5.4)
        self.assertEqual(result["mmi"], 5.1)

    def test_by_id_not_found(self):
        fetcher = _fake_fetcher_factory(
            {"query": {"type": "FeatureCollection", "features": []}}
        )
        result = acint.acint_usgs_earthquake_by_id("us7000zzzz", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_by_id_invalid(self):
        with self.assertRaises(ValidationError):
            acint.acint_usgs_earthquake_by_id("id com espaço!")

    def test_count(self):
        fetcher = _fake_fetcher_factory({"count": {"count": 42}})
        result = acint.acint_usgs_earthquake_count(
            start_date="2026-12-01", end_date="2026-12-07",
            magnitude_min=4.0, fetcher=fetcher,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 42)

    def test_count_invalid_date(self):
        with self.assertRaises(ValidationError):
            acint.acint_usgs_earthquake_count(start_date="07/12/2026")

    def test_magnitude_stats(self):
        result = acint.acint_usgs_earthquake_magnitude_stats(
            [{"magnitude": 5.4}, {"magnitude": 3.1}, {"magnitude": 6.2}]
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["max"], 6.2)
        self.assertEqual(result["by_band"]["5-6"], 1)
        self.assertEqual(result["by_band"]["6-7"], 1)

    def test_magnitude_stats_empty(self):
        result = acint.acint_usgs_earthquake_magnitude_stats([])
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 0)


class TestEmscGeofon(unittest.TestCase):
    def test_emsc_recent(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_JSON})
        result = acint.acint_emsc_earthquakes_recent(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["earthquakes"][0]["place"], "REGIÃO DE TESTE")

    def test_emsc_near(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_JSON})
        result = acint.acint_emsc_earthquakes_near(
            45.0, 10.0, radius_km=500, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["earthquakes"][0]["magnitude"], 4.2)

    def test_geofon_recent(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_JSON})
        result = acint.acint_geofon_earthquakes_recent(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)


class TestStations(unittest.TestCase):
    def test_iris_list(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_STATION_TEXT})
        result = acint.acint_iris_station_list(network="IU", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["stations"][0]["station"], "ANMO")

    def test_iris_near(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_STATION_TEXT})
        result = acint.acint_iris_station_near(
            -22.9, -43.2, radius_km=50, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["station"], "R1234")
        self.assertLess(result["stations"][0]["distance_km"], 1.0)

    def test_raspberry_shake_near(self):
        fetcher = _fake_fetcher_factory({"query": _FDSN_STATION_TEXT})
        result = acint.acint_raspberry_shake_stations_near(
            -22.9, -43.2, radius_km=50, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_invalid_lat(self):
        with self.assertRaises(ValidationError):
            acint.acint_iris_station_near(100.0, 0.0)


class TestSeismicOffline(unittest.TestCase):
    def test_magnitude_energy(self):
        result = acint.acint_seismic_magnitude_energy(6.0)
        self.assertTrue(result["ok"])
        self.assertAlmostEqual(result["energy_joules"], 10 ** 13.8, delta=1e12)
        self.assertGreater(result["tnt_equivalent_tonnes"], 1000)

    def test_magnitude_energy_invalid(self):
        with self.assertRaises(ValidationError):
            acint.acint_seismic_magnitude_energy(11.0)

    def test_intensity_estimate(self):
        result = acint.acint_seismic_intensity_estimate(6.0, 10.0, 50.0)
        self.assertTrue(result["ok"])
        self.assertIn(result["mmi_roman"], ("IV", "V", "VI", "VII"))
        self.assertGreater(result["hypocentral_distance_km"], 50.0)

    def test_intensity_estimate_invalid(self):
        with self.assertRaises(ValidationError):
            acint.acint_seismic_intensity_estimate(6.0, -5.0, 50.0)


class TestVolcano(unittest.TestCase):
    def test_eruptions_recent(self):
        fetcher = _fake_fetcher_factory(
            {"gvp_currenteruptions": _GVP_ERUPTIONS_HTML}
        )
        result = acint.acint_volcano_eruptions_recent(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["eruptions"][0]["volcano"], "Etna")

    def test_eruptions_no_data(self):
        fetcher = _fake_fetcher_factory({"gvp_currenteruptions": "<html></html>"})
        result = acint.acint_volcano_eruptions_recent(fetcher=fetcher)
        self.assertFalse(result["ok"])

    def test_by_name_found(self):
        fetcher = _fake_fetcher_factory({"search_volcano": _GVP_SEARCH_HTML})
        result = acint.acint_volcano_by_name("Etna", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["type"], "Estratovulcão")

    def test_by_name_not_found(self):
        fetcher = _fake_fetcher_factory({"search_volcano": "<table></table>"})
        result = acint.acint_volcano_by_name("Inexistente", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestNdbc(unittest.TestCase):
    def test_buoy_parse(self):
        record = acint.acint_ndbc_buoy_parse(_NDBC_TXT)
        self.assertTrue(record["ok"])
        self.assertEqual(record["wave_height_m"], 1.8)
        self.assertEqual(record["wind_speed_ms"], 5.2)
        self.assertEqual(record["water_temperature_c"], 25.3)
        self.assertEqual(record["timestamp"], "2026-12-07T00:00:00+00:00")

    def test_buoy_parse_short(self):
        with self.assertRaises(ValidationError):
            acint.acint_ndbc_buoy_parse("só uma linha")

    def test_buoy_latest(self):
        fetcher = _fake_fetcher_factory({"realtime2": _NDBC_TXT})
        result = acint.acint_ndbc_buoy_latest("41001", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["buoy"], "41001")
        self.assertEqual(result["wave_height_m"], 1.8)

    def test_buoy_latest_invalid(self):
        with self.assertRaises(ValidationError):
            acint.acint_ndbc_buoy_latest("!!")

    def test_buoy_list_active(self):
        fetcher = _fake_fetcher_factory({"station_table": _NDBC_TABLE})
        result = acint.acint_ndbc_buoy_list_active(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["buoys"][0]["id"], "41001")

    def test_buoy_wave_summary(self):
        record = acint.acint_ndbc_buoy_parse(_NDBC_TXT)
        result = acint.acint_ndbc_buoy_wave_summary(record)
        self.assertTrue(result["ok"])
        self.assertEqual(result["wave_height_m"], 1.8)
        self.assertEqual(result["sea_state"], "mar agitado")

    def test_buoy_wave_summary_no_data(self):
        result = acint.acint_ndbc_buoy_wave_summary({})
        self.assertTrue(result["ok"])
        self.assertIsNone(result["wave_height_m"])


class TestCoops(unittest.TestCase):
    def test_tide_predictions(self):
        payload = {"predictions": [
            {"t": "2026-12-07 00:00", "v": "1.234", "type": "H"},
            {"t": "2026-12-07 06:12", "v": "0.123", "type": "L"},
        ]}
        fetcher = _fake_fetcher_factory({"datagetter": payload})
        result = acint.acint_noaa_tide_predictions(
            "9414290", "2026-12-07", "2026-12-08", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["predictions"][0]["type"], "H")

    def test_tide_predictions_bad_station(self):
        with self.assertRaises(ValidationError):
            acint.acint_noaa_tide_predictions("123", "2026-12-07", "2026-12-08")

    def test_water_level(self):
        payload = {"data": [
            {"t": "2026-12-07 00:00", "v": "1.5", "s": "0.01", "q": "v"},
        ]}
        fetcher = _fake_fetcher_factory({"datagetter": payload})
        result = acint.acint_noaa_water_level(
            "9414290", "2026-12-07", "2026-12-07", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["readings"][0]["level_m"], 1.5)

    def test_water_level_bad_interval(self):
        with self.assertRaises(ValidationError):
            acint.acint_noaa_water_level(
                "9414290", "2026-12-07", "2026-12-07", interval="diário"
            )

    def test_tide_stations_near(self):
        fetcher = _fake_fetcher_factory({"stations.json": _COOPS_STATIONS})
        result = acint.acint_noaa_tide_stations_near(
            37.8, -122.46, radius_km=50, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["name"], "San Francisco")

    def test_currents_predictions(self):
        payload = {"current_predictions": {"cp": [
            {"Time": "2026-12-07 00:00", "Velocity_Major": "1.2",
             "Direction": "90", "Type": "slack", "Depth": "5"},
        ]}}
        fetcher = _fake_fetcher_factory({"datagetter": payload})
        result = acint.acint_noaa_currents_predictions(
            "9414290", "2026-12-07", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["events"][0]["type"], "slack")

    def test_sea_level_trend(self):
        rows = []
        for month in range(1, 25):
            rows.append({
                "t": f"2025-{month:02d}-15 00:00" if month <= 12 else f"2026-{month - 12:02d}-15 00:00",
                "v": str(1.0 + 0.003 * month),
            })
        fetcher = _fake_fetcher_factory({"datagetter": {"data": rows}})
        result = acint.acint_sea_level_trend("9414290", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertGreater(result["trend_mm_per_year"], 0)
        self.assertEqual(result["points_used"], 24)


class TestMarineGnss(unittest.TestCase):
    def test_nws_marine_conditions(self):
        payload = {"properties": {"periods": [
            {"name": "Hoje", "startTime": "2026-12-07T00:00:00-05:00",
             "endTime": "2026-12-07T18:00:00-05:00",
             "windSpeed": "10 kt", "windDirection": "NE",
             "shortForecast": "Vento moderado",
             "detailedForecast": "Vento NE 10 kt, ondas 1 m."},
        ]}}
        fetcher = _fake_fetcher_factory({"zones/marine": payload})
        result = acint.acint_noaa_marine_conditions("ANZ530", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["periods"][0]["wind_speed"], "10 kt")

    def test_nws_marine_bad_zone(self):
        with self.assertRaises(ValidationError):
            acint.acint_noaa_marine_conditions("zona!")

    def test_openmeteo_marine(self):
        payload = {"hourly": {
            "time": ["2026-12-07T00:00", "2026-12-07T01:00"],
            "wave_height": [1.2, 1.4],
            "wave_direction": [90, 95],
            "wave_period": [8.0, 8.5],
            "sea_surface_temperature": [25.0, 25.1],
        }}
        fetcher = _fake_fetcher_factory({"marine": payload})
        result = acint.acint_openmeteo_marine_forecast(
            -22.9, -43.2, days=1, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["max_wave_height_m"], 1.4)

    def test_ioos_station_search(self):
        payload = {"stations": [
            {"id": "ioos-1", "name": "Estação Teste", "region": "GOM",
             "lat": 28.0, "lon": -90.0, "variables": ["waves"]},
        ]}
        fetcher = _fake_fetcher_factory({"stations": payload})
        result = acint.acint_ioos_station_search(region="GOM", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["latitude"], 28.0)

    def test_argo_float_search(self):
        index = (
            "# Argo index\n"
            "argo/4901234/4901234_prof.nc,2026-12-01,2026-12-01,"
            "-22.9,-43.2,atlantic,APEX,IFREMER\n"
            "argo/4905678/4905678_prof.nc,2026-12-01,2026-12-01,"
            "40.0,10.0,atlantic,APEX,IFREMER\n"
        )
        fetcher = _fake_fetcher_factory({"argo_index": index})
        result = acint.acint_argo_float_search(
            (-23.5, -44.0, -22.0, -42.0), fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertIn("4901234", result["floats"][0]["file"])

    def test_lightning_maps_url(self):
        result = acint.acint_lightning_maps_url(-22.9, -43.2, zoom=7)
        self.assertTrue(result["ok"])
        self.assertIn("lightningmaps.org", result["url"])
        self.assertIn("y=-22.9", result["url"])
        self.assertIn("z=7", result["url"])

    def test_cors_station_search(self):
        page = "ABCD -22.900 -43.200 Estação Teste\nEFGH 40.000 10.000 Outra\n"
        fetcher = _fake_fetcher_factory({"CORS/": page})
        result = acint.acint_gnss_cors_station_search(
            -22.9, -43.2, radius_km=10, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["code"], "ABCD")

    def test_cors_no_data(self):
        fetcher = _fake_fetcher_factory({"CORS/": "nada aqui"})
        result = acint.acint_gnss_cors_station_search(-22.9, -43.2, fetcher=fetcher)
        self.assertFalse(result["ok"])

    def test_igs_station_search(self):
        fetcher = _fake_fetcher_factory({"stations/": _IGS_HTML})
        result = acint.acint_gnss_igs_station_search(network="IGS", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["stations"][0]["code"], "BRAZ")

    def test_sources_registry(self):
        self.assertIn("usgs", acint.SOURCES)
        self.assertIn("ndbc", acint.SOURCES)
        self.assertFalse(acint.SOURCES["usgs"]["needs_key"])
        self.assertIn(
            "acint_usgs_earthquakes_recent",
            acint.SOURCES["usgs"]["functions"],
        )


if __name__ == "__main__":
    unittest.main()
