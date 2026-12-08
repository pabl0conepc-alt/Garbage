"""Testes dos conectores OSINT de clima e espaço — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_weather_space.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_weather_space as ws
from garbage_intel.net import FetchResult

TLE_ISS_LINE1 = "1 25544U 98067A   24001.50000000  .00016717  00000-0  10270-3 0  9000"
TLE_ISS_LINE2 = "2 25544  51.6416 208.9163 0006703  69.9862  25.2906 15.49560544    10"
TLE_TIANGONG_LINE1 = "1 48274U 21035A   24001.50000000  .00010000  00000-0  10000-3 0  9001"
TLE_TIANGONG_LINE2 = "2 48274  41.5000 100.0000 0001000  90.0000 270.0000 15.50000000    10"

TLE_TWO_SETS = (
    "ISS (ZARYA)\n" + TLE_ISS_LINE1 + "\n" + TLE_ISS_LINE2 + "\n"
    "TIANHE\n" + TLE_TIANGONG_LINE1 + "\n" + TLE_TIANGONG_LINE2 + "\n"
)
TLE_ONE_SET = "ISS (ZARYA)\n" + TLE_ISS_LINE1 + "\n" + TLE_ISS_LINE2 + "\n"

SATCAT_TEXT = (
    "      25544  98067A   1998-11-20  ISS (ZARYA)\n"
    "      48274  21035A   2021-04-29  TIANHE\n"
)

ALL_KEYS = {
    "OPENWEATHERMAP_API_KEY": "test-owm-key",
    "N2YO_API_KEY": "test-n2yo-key",
    "NASA_API_KEY": "test-nasa-key",
    "SPACE_TRACK_USERNAME": "test-user",
    "SPACE_TRACK_PASSWORD": "test-pass",
}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="a" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _WeatherSpaceTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = ws.FETCH
        self.stub = _StubFetch(self.routes)
        ws.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        ws.FETCH = self._orig_fetch


# --- Parser de TLE ----------------------------------------------------------

class TestTleParser(unittest.TestCase):
    def test_dois_conjuntos(self):
        sets = ws._parse_tle_sets(TLE_TWO_SETS)
        self.assertEqual(len(sets), 2)
        self.assertEqual(sets[0]["name"], "ISS (ZARYA)")
        self.assertEqual(sets[0]["norad_id"], 25544)
        self.assertEqual(sets[1]["norad_id"], 48274)

    def test_conjunto_incompleto_descartado(self):
        sets = ws._parse_tle_sets("SAT X\n1 25544U resto\n")
        self.assertEqual(sets, [])

    def test_texto_vazio(self):
        self.assertEqual(ws._parse_tle_sets(""), [])


# --- NOAA NWS ---------------------------------------------------------------

def _nws_dispatch(url: str):
    if "/points/" in url:
        return 200, {"properties": {
            "forecast": "https://api.weather.gov/gridpoints/OKX/33,37/forecast",
            "relativeLocation": {"properties": {"city": "New York", "state": "NY"}},
        }}, {}
    if "/gridpoints/" in url:
        return 200, {"properties": {"periods": [
            {"name": "Today", "startTime": "2026-12-07T06:00:00-05:00",
             "endTime": "2026-12-07T18:00:00-05:00", "temperature": 15,
             "temperatureUnit": "F", "windSpeed": "5 mph",
             "windDirection": "NW", "shortForecast": "Sunny",
             "detailedForecast": "Sunny all day."},
        ]}}, {}
    return 404, None, {}


class TestNws(_WeatherSpaceTestCase):
    routes = {
        "https://api.weather.gov/alerts/active": (
            200, {"features": [
                {"properties": {"event": "Heat Advisory", "severity": "Moderate",
                                "certainty": "Likely", "headline": "Heat Advisory",
                                "areaDesc": "New York", "effective": "2026-12-07T10:00:00-05:00",
                                "expires": "2026-12-07T20:00:00-05:00",
                                "senderName": "NWS New York NY",
                                "description": "Hot weather expected."}},
            ]}, {},
        ),
        "https://api.weather.gov/stations/": (
            200, {"properties": {
                "timestamp": "2026-12-07T12:00:00Z", "textDescription": "Clear",
                "temperature": {"value": 10.0, "unitCode": "wmoUnit:degC"},
                "dewpoint": {"value": 5.0, "unitCode": "wmoUnit:degC"},
                "windDirection": {"value": 320, "unitCode": "wmoUnit:degree_(angle)"},
                "windSpeed": {"value": 3.0, "unitCode": "wmoUnit:km_h-1"},
                "windGust": {"value": None, "unitCode": "wmoUnit:km_h-1"},
                "barometricPressure": {"value": 101500, "unitCode": "wmoUnit:Pa"},
                "relativeHumidity": {"value": 60, "unitCode": "wmoUnit:percent"},
                "visibility": {"value": 16000, "unitCode": "wmoUnit:m"},
            }}, {},
        ),
        "https://api.weather.gov/": _nws_dispatch,
    }

    def test_point_forecast_sucesso(self):
        result = ws.nws_point_forecast(40.7, -74.0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "nws")
        self.assertTrue(result["covered"])
        self.assertEqual(result["periods"][0]["short_forecast"], "Sunny")
        self.assertEqual(result["periods"][0]["temperature"], 15)
        self.assertEqual(result["location"]["city"], "New York")
        # duas chamadas: /points e a URL de forecast devolvida
        self.assertEqual(len(self.stub.calls), 2)
        _, kwargs = self.stub.calls[0]
        self.assertIn("api.weather.gov", kwargs["allowed_hosts"])
        self.assertIn("User-Agent", kwargs["headers"])

    def test_alerts_sucesso(self):
        result = ws.nws_alerts(40.7, -74.0)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["event"], "Heat Advisory")
        self.assertEqual(result["alerts"][0]["severity"], "Moderate")

    def test_station_observation_sucesso(self):
        result = ws.nws_station_observation("KJFK")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["temperature_c"], 10.0)
        self.assertEqual(result["relative_humidity_pct"], 60)
        self.assertIn("KJFK", self.stub.calls[-1][0])

    def test_latitude_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            ws.nws_point_forecast(91.0, 0.0)
        with self.assertRaises(ValidationError):
            ws.nws_alerts(0.0, 181.0)

    def test_estacao_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            ws.nws_station_observation("JFK1")
        with self.assertRaises(ValidationError):
            ws.nws_station_observation("")


class TestNwsNotCovered(_WeatherSpaceTestCase):
    routes = {}

    def test_ponto_fora_da_area_vira_erro_sem_excecao(self):
        result = ws.nws_point_forecast(-22.9, -43.1)
        self.assertFalse(result["ok"])
        self.assertIn("404", result["error"])

    def test_observacao_404_vira_found_false(self):
        result = ws.nws_station_observation("XXXX")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestNwsRateLimit(_WeatherSpaceTestCase):
    routes = {"https://api.weather.gov/points/": (
        429, None, {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = ws.nws_point_forecast(40.7, -74.0)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


# --- OpenWeatherMap ---------------------------------------------------------

def _owm_dispatch(url: str):
    if "/weather?" in url:
        return 200, {
            "name": "São Gonçalo", "coord": {"lat": -22.83, "lon": -43.05},
            "main": {"temp": 28.5, "feels_like": 30.0, "temp_min": 25.0,
                     "temp_max": 31.0, "humidity": 70, "pressure": 1012},
            "wind": {"speed": 3.5, "deg": 120},
            "weather": [{"main": "Clouds", "description": "nublado"}],
            "clouds": {"all": 40}, "sys": {"country": "BR"}, "dt": 1700000000,
        }, {}
    if "/forecast?" in url:
        return 200, {
            "city": {"name": "São Gonçalo"},
            "list": [
                {"dt": 1700000000, "dt_txt": "2026-12-07 12:00:00",
                 "main": {"temp": 28.5, "feels_like": 30.0, "temp_min": 25.0,
                          "temp_max": 31.0, "humidity": 70, "pressure": 1012},
                 "wind": {"speed": 3.5, "deg": 120},
                 "weather": [{"main": "Clouds", "description": "nublado"}],
                 "pop": 0.2},
            ],
        }, {}
    return 404, None, {}


class TestOpenWeatherMap(_WeatherSpaceTestCase):
    routes = {"https://api.openweathermap.org/data/2.5/": _owm_dispatch}

    def test_current_por_cidade(self):
        result = ws.openweathermap_current(city="São Gonçalo,BR")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["temperature_c"], 28.5)
        self.assertEqual(result["country"], "BR")
        self.assertEqual(result["condition"], "nublado")
        self.assertIn("q=S%C3%A3o%20Gon%C3%A7alo%2CBR", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.openweathermap.org", kwargs["allowed_hosts"])

    def test_current_por_coordenadas(self):
        result = ws.openweathermap_current(lat=-22.83, lon=-43.05)
        self.assertTrue(result["ok"])
        self.assertEqual(result["name"], "São Gonçalo")
        self.assertIn("lat=-22.83", self.stub.calls[-1][0])

    def test_forecast_sucesso(self):
        result = ws.openweathermap_forecast(city="São Gonçalo,BR", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["forecast"]), 1)
        self.assertEqual(result["forecast"][0]["precipitation_probability"], 0.2)

    def test_sem_localizacao_levanta(self):
        with self.assertRaises(ValidationError):
            ws.openweathermap_current()

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.openweathermap_forecast(city="Rio", limit=41)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"OPENWEATHERMAP_API_KEY": ""}):
            result = ws.openweathermap_current(city="Rio")
        self.assertFalse(result["ok"])
        self.assertIn("OPENWEATHERMAP_API_KEY", result["error"])


class TestOpenWeatherMapHttpError(_WeatherSpaceTestCase):
    routes = {"https://api.openweathermap.org/data/2.5/": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = ws.openweathermap_current(city="Rio")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class TestOpenWeatherMapInvalidJson(_WeatherSpaceTestCase):
    routes = {"https://api.openweathermap.org/data/2.5/": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = ws.openweathermap_current(city="Rio")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- MET Norway -------------------------------------------------------------

class TestMetNorway(_WeatherSpaceTestCase):
    routes = {"https://api.met.no/weatherapi/locationforecast/2.0/compact": (
        200, {"properties": {
            "meta": {"updated_at": "2026-12-07T10:00:00Z"},
            "timeseries": [
                {"time": "2026-12-07T12:00:00Z",
                 "data": {"instant": {"details": {
                     "air_temperature": 5.0, "relative_humidity": 80.0,
                     "air_pressure_at_sea_level": 1015.0, "wind_speed": 4.5,
                     "wind_from_direction": 200.0, "cloud_area_fraction": 75.0}},
                          "next_1_hours": {
                              "summary": {"symbol_code": "cloudy"},
                              "details": {"precipitation_amount": 0.2}}}},
                {"time": "2026-12-07T13:00:00Z",
                 "data": {"instant": {"details": {"air_temperature": 6.0}},
                          "next_1_hours": {
                              "summary": {"symbol_code": "rain"},
                              "details": {"precipitation_amount": 1.5}}}},
            ],
        }}, {},
    )}

    def test_forecast_sucesso(self):
        result = ws.metnorway_forecast(59.91, 10.75)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "metnorway")
        self.assertEqual(len(result["hours"]), 2)
        self.assertEqual(result["hours"][0]["temperature_c"], 5.0)
        self.assertEqual(result["hours"][0]["symbol_code"], "cloudy")
        self.assertEqual(result["hours"][1]["precipitation_mm"], 1.5)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.met.no", kwargs["allowed_hosts"])
        self.assertIn("User-Agent", kwargs["headers"])

    def test_coordenada_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            ws.metnorway_forecast(100.0, 10.0)


# --- Aviation Weather Center ------------------------------------------------

class TestAwc(_WeatherSpaceTestCase):
    routes = {
        "https://aviationweather.gov/api/data/metar": (
            200, [{"icaoId": "KJFK", "obsTime": 1700000000, "rawOb": "KJFK 071251Z 32008KT 10SM FEW050 10/05 A3015",
                   "temp": 10.0, "dewp": 5.0, "wdir": 320, "wspd": 8, "wgst": None,
                   "visib": "10", "altim": 1015.0, "fltCat": "VFR",
                   "clouds": [{"cover": "FEW", "base": 5000}], "wxString": ""}], {},
        ),
        "https://aviationweather.gov/api/data/taf": (
            200, [{"icaoId": "KJFK", "rawTAF": "TAF KJFK 071120Z 0712/0812 32008KT P6SM FEW050",
                   "validTimeFrom": 1700000000, "validTimeTo": 1700100000,
                   "fcst": [{"timeFrom": 1700000000, "timeTo": 1700020000,
                             "wdir": 320, "wspd": 8, "wgst": None, "visib": "6+",
                             "fltCat": "VFR",
                             "clouds": [{"cover": "FEW", "base": 5000}],
                             "wxString": ""}]}], {},
        ),
        "https://aviationweather.gov/api/data/airsigmet": (
            200, [{"airsigmetType": "SIGMET", "hazard": "TS", "severity": "SEV",
                   "validTimeFrom": 1700000000, "validTimeTo": 1700040000,
                   "area": "New York", "rawAirSigmet": "WSUS32 ..."}], {},
        ),
        "https://aviationweather.gov/api/data/pirep": (
            200, [{"icaoId": "KJFK", "obsTime": 1700000000, "acType": "B738",
                   "fltLvl": "350", "turbType": "LGT", "icgType": None,
                   "rawOb": "UA /OV KJFK /TM 1200 /FL350 /TP B738 /TB LGT"}], {},
        ),
    }

    def test_metar_sucesso(self):
        result = ws.awc_metar("KJFK")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["temperature_c"], 10.0)
        self.assertEqual(result["flight_category"], "VFR")
        self.assertIn("KJFK", result["raw_text"])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("aviationweather.gov", kwargs["allowed_hosts"])

    def test_metar_minusculo_normalizado(self):
        result = ws.awc_metar("kjfk")
        self.assertTrue(result["ok"])
        self.assertIn("ids=KJFK", self.stub.calls[-1][0])

    def test_taf_sucesso(self):
        result = ws.awc_taf("KJFK")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["forecast"]), 1)
        self.assertEqual(result["forecast"][0]["wind_speed_kt"], 8)

    def test_sigmet_sucesso(self):
        result = ws.awc_sigmet(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["advisories"][0]["type"], "SIGMET")
        self.assertEqual(result["advisories"][0]["hazard"], "TS")

    def test_pirep_sucesso(self):
        result = ws.awc_pirep(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reports"][0]["aircraft_type"], "B738")
        self.assertEqual(result["reports"][0]["altitude_ft"], 350)

    def test_estacao_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            ws.awc_metar("JFK1")
        with self.assertRaises(ValidationError):
            ws.awc_taf("TOOLONG")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.awc_sigmet(limit=0)
        with self.assertRaises(ValidationError):
            ws.awc_pirep(limit=101)


class TestAwcNotFound(_WeatherSpaceTestCase):
    routes = {}

    def test_metar_404_vira_found_false(self):
        result = ws.awc_metar("XXXX")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- CelesTrak --------------------------------------------------------------

def _celestrak_dispatch(url: str):
    if "GROUP=stations" in url:
        return 200, TLE_TWO_SETS.encode("utf-8"), {}
    if "CATNR=25544" in url:
        return 200, TLE_ONE_SET.encode("utf-8"), {}
    if "satcat.txt" in url:
        return 200, SATCAT_TEXT.encode("utf-8"), {}
    return 404, None, {}


class TestCelesTrak(_WeatherSpaceTestCase):
    routes = {"https://celestrak.org/": _celestrak_dispatch}

    def test_tle_group_sucesso(self):
        result = ws.celestrak_tle_group("stations", limit=1)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["satellites"]), 1)
        self.assertEqual(result["satellites"][0]["norad_id"], 25544)
        self.assertEqual(result["satellites"][0]["line1"], TLE_ISS_LINE1)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("celestrak.org", kwargs["allowed_hosts"])
        self.assertIn("GROUP=stations", self.stub.calls[-1][0])

    def test_tle_group_todos(self):
        result = ws.celestrak_tle_group("stations")
        self.assertEqual(len(result["satellites"]), 2)

    def test_tle_by_norad_sucesso(self):
        result = ws.celestrak_tle_by_norad(25544)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "ISS (ZARYA)")
        self.assertEqual(result["line2"], TLE_ISS_LINE2)

    def test_satcat_search_sucesso(self):
        result = ws.celestrak_satcat_search("iss")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["norad_id"], 25544)

    def test_satcat_sem_resultado(self):
        result = ws.celestrak_satcat_search("zzz-inexistente")
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], [])

    def test_grupo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.celestrak_tle_group("grupo-inexistente")

    def test_norad_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.celestrak_tle_by_norad(0)
        with self.assertRaises(ValidationError):
            ws.celestrak_tle_by_norad(-5)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.celestrak_tle_group("stations", limit=0)


class TestCelesTrakNotFound(_WeatherSpaceTestCase):
    routes = {}

    def test_tle_by_norad_404_vira_found_false(self):
        result = ws.celestrak_tle_by_norad(999999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- N2YO -------------------------------------------------------------------

def _n2yo_dispatch(url: str):
    if "/positions/" in url:
        return 200, {"info": {"satname": "ISS (ZARYA)", "transactionscount": 1},
                     "positions": [
                         {"timestamp": 1700000000, "satlatitude": 10.0,
                          "satlongitude": -20.0, "sataltitude": 420.0,
                          "azimuth": 180.0, "elevation": 45.0,
                          "ra": 100.0, "dec": 20.0},
                     ]}, {}
    if "/tle/" in url:
        return 200, {"info": {"satname": "ISS (ZARYA)"},
                     "tle": TLE_ISS_LINE1 + "\r\n" + TLE_ISS_LINE2 + "\r\n"}, {}
    if "/visualpasses/" in url:
        return 200, {"info": {"satname": "ISS (ZARYA)", "passescount": 1},
                     "passes": [
                         {"startUTC": 1700000000, "endUTC": 1700000600,
                          "startAz": 200.0, "endAz": 100.0, "duration": 600,
                          "mag": -3.0, "maxEl": 60.0},
                     ]}, {}
    return 404, None, {}


class TestN2yo(_WeatherSpaceTestCase):
    routes = {"https://api.n2yo.com/rest/v1/satellite/": _n2yo_dispatch}

    def test_positions_sucesso(self):
        result = ws.n2yo_positions(25544, -22.9, -43.1, 10, seconds=60)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["satellite_name"], "ISS (ZARYA)")
        self.assertEqual(result["positions"][0]["altitude_km"], 420.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.n2yo.com", kwargs["allowed_hosts"])
        self.assertIn("/positions/25544/-22.9/-43.1/10/60/", self.stub.calls[-1][0])

    def test_tle_sucesso(self):
        result = ws.n2yo_tle(25544)
        self.assertTrue(result["ok"])
        self.assertEqual(result["line1"], TLE_ISS_LINE1)
        self.assertEqual(result["line2"], TLE_ISS_LINE2)

    def test_visual_passes_sucesso(self):
        result = ws.n2yo_visual_passes(25544, -22.9, -43.1, 10, days=2)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["passes"]), 1)
        self.assertEqual(result["passes"][0]["duration_s"], 600)
        self.assertEqual(result["passes"][0]["magnitude"], -3.0)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"N2YO_API_KEY": ""}):
            result = ws.n2yo_tle(25544)
        self.assertFalse(result["ok"])
        self.assertIn("N2YO_API_KEY", result["error"])

    def test_parametros_invalidos_levantam(self):
        with self.assertRaises(ValidationError):
            ws.n2yo_positions(25544, 91.0, 0.0, 10)
        with self.assertRaises(ValidationError):
            ws.n2yo_positions(25544, 0.0, 0.0, -1)
        with self.assertRaises(ValidationError):
            ws.n2yo_positions(25544, 0.0, 0.0, 10, seconds=301)
        with self.assertRaises(ValidationError):
            ws.n2yo_visual_passes(25544, 0.0, 0.0, 10, days=11)
        with self.assertRaises(ValidationError):
            ws.n2yo_visual_passes(25544, 0.0, 0.0, 10, min_visibility=91)


class TestN2yoRateLimit(_WeatherSpaceTestCase):
    routes = {"https://api.n2yo.com/rest/v1/satellite/": (
        429, None, {"retry-after": "60"},
    )}

    def test_429_registra_retry_after(self):
        result = ws.n2yo_tle(25544)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")


# --- Space-Track.org ---------------------------------------------------------

def _spacetrack_dispatch(url: str):
    if url.endswith("/ajaxauth/login"):
        return 200, {"Login": "Success"}, {
            "Set-Cookie": "spacetrack_session=abc123; Path=/; HttpOnly",
        }
    if "/class/gp/" in url:
        return 200, [{
            "NORAD_CAT_ID": "25544", "OBJECT_NAME": "ISS",
            "OBJECT_ID": "1998-067A", "EPOCH": "2026-12-07T00:00:00",
            "MEAN_MOTION": "15.49", "ECCENTRICITY": "0.0006703",
            "INCLINATION": "51.6416",
            "TLE_LINE1": TLE_ISS_LINE1, "TLE_LINE2": TLE_ISS_LINE2,
        }], {}
    if "/class/decay/" in url:
        return 200, [{
            "NORAD_CAT_ID": "48274", "OBJECT_NAME": "TIANHE",
            "OBJECT_ID": "2021-035A", "DECAY_EPOCH": "2027-01-01T00:00:00",
            "DECAY_DATE": "2027-01-01", "SOURCE": "SATCAT", "MSG": "",
        }], {}
    return 404, None, {}


class TestSpaceTrack(_WeatherSpaceTestCase):
    routes = {"https://www.space-track.org": _spacetrack_dispatch}

    def test_tle_sucesso(self):
        result = ws.spacetrack_tle(25544)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["object_name"], "ISS")
        self.assertEqual(result["line1"], TLE_ISS_LINE1)
        # login + consulta: duas chamadas; a segunda leva o cookie
        self.assertEqual(len(self.stub.calls), 2)
        login_url, login_kwargs = self.stub.calls[0]
        self.assertTrue(login_url.endswith("/ajaxauth/login"))
        self.assertEqual(login_kwargs["method"], "POST")
        self.assertTrue(login_kwargs.get("keep_all_headers"))
        query_url, query_kwargs = self.stub.calls[1]
        self.assertIn("/class/gp/NORAD_CAT_ID/25544/", query_url)
        self.assertEqual(query_kwargs["headers"]["Cookie"],
                         "spacetrack_session=abc123")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.space-track.org", kwargs["allowed_hosts"])

    def test_decay_sucesso(self):
        result = ws.spacetrack_decay(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["norad_id"], 48274)
        self.assertEqual(result["entries"][0]["decay_date"], "2027-01-01")

    def test_sem_usuario(self):
        with mock.patch.dict(os.environ, {"SPACE_TRACK_USERNAME": ""}):
            result = ws.spacetrack_tle(25544)
        self.assertFalse(result["ok"])
        self.assertIn("SPACE_TRACK_USERNAME", result["error"])

    def test_sem_senha(self):
        with mock.patch.dict(os.environ, {"SPACE_TRACK_PASSWORD": ""}):
            result = ws.spacetrack_tle(25544)
        self.assertFalse(result["ok"])
        self.assertIn("SPACE_TRACK_PASSWORD", result["error"])

    def test_norad_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.spacetrack_tle(0)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ws.spacetrack_decay(limit=51)


class TestSpaceTrackLoginFail(_WeatherSpaceTestCase):
    routes = {"https://www.space-track.org": (
        401, {"error": "bad login"}, {},
    )}

    def test_login_401_nao_levanta(self):
        result = ws.spacetrack_tle(25544)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 401)
        self.assertIn("SPACE_TRACK_USERNAME", result["error"])


class TestSpaceTrackNoCookie(_WeatherSpaceTestCase):
    routes = {"https://www.space-track.org": (
        200, {"Login": "Success"}, {},
    )}

    def test_login_sem_cookie_nao_levanta(self):
        result = ws.spacetrack_tle(25544)
        self.assertFalse(result["ok"])
        self.assertIn("cookie", result["error"])


# --- NASA APIs ---------------------------------------------------------------

def _nasa_dispatch(url: str):
    if "/planetary/apod" in url:
        return 200, {
            "date": "2026-12-07", "title": "Nebulosa Teste",
            "explanation": "Uma nebulosa bonita.",
            "media_type": "image",
            "url": "https://apod.nasa.gov/apod/image/test.jpg",
            "hdurl": "https://apod.nasa.gov/apod/image/test_hd.jpg",
            "copyright": "NASA",
        }, {}
    if "/neo/rest/v1/feed" in url:
        return 200, {
            "element_count": 1,
            "near_earth_objects": {
                "2026-12-07": [{
                    "id": "123456", "name": "Teste (2026 AA)",
                    "absolute_magnitude_h": 22.0,
                    "estimated_diameter": {"kilometers": {
                        "estimated_diameter_min": 0.1,
                        "estimated_diameter_max": 0.2}},
                    "is_potentially_hazardous_asteroid": False,
                    "close_approach_data": [{
                        "close_approach_date": "2026-12-07",
                        "miss_distance": {"kilometers": "1000000"},
                        "relative_velocity": {"kilometers_per_hour": "50000"},
                    }],
                }],
            },
        }, {}
    if "/mars-photos/" in url:
        return 200, {"photos": [
            {"id": 1, "sol": 1000, "earth_date": "2026-12-07",
             "img_src": "https://mars.nasa.gov/msl-raw-images/test.jpg",
             "camera": {"name": "NAVCAM"},
             "rover": {"name": "Curiosity"}},
        ]}, {}
    if "/planetary/earth/imagery" in url:
        return 200, b"\x89PNG\r\n\x1a\nfake-image-bytes", {
            "content-type": "image/png",
        }
    return 404, None, {}


class TestNasa(_WeatherSpaceTestCase):
    routes = {"https://api.nasa.gov": _nasa_dispatch}

    def test_apod_sucesso(self):
        result = ws.nasa_apod()
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Nebulosa Teste")
        self.assertEqual(result["media_type"], "image")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.nasa.gov", kwargs["allowed_hosts"])

    def test_apod_com_data(self):
        result = ws.nasa_apod(on_date="2026-12-01")
        self.assertTrue(result["ok"])
        self.assertIn("date=2026-12-01", self.stub.calls[-1][0])

    def test_neo_feed_sucesso(self):
        result = ws.nasa_neo_feed("2026-12-07", "2026-12-08")
        self.assertTrue(result["ok"])
        self.assertEqual(result["element_count"], 1)
        entry = result["by_day"]["2026-12-07"][0]
        self.assertEqual(entry["name"], "Teste (2026 AA)")
        self.assertFalse(entry["potentially_hazardous"])
        self.assertEqual(entry["miss_distance_km"], "1000000")

    def test_mars_photos_sucesso(self):
        result = ws.nasa_mars_photos("curiosity", sol=1000, camera="NAVCAM")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(len(result["photos"]), 1)
        self.assertEqual(result["photos"][0]["camera"], "NAVCAM")
        self.assertIn("sol=1000", self.stub.calls[-1][0])

    def test_mars_photos_por_data(self):
        result = ws.nasa_mars_photos("perseverance", earth_date="2026-12-07")
        self.assertTrue(result["ok"])
        self.assertIn("earth_date=2026-12-07", self.stub.calls[-1][0])

    def test_earth_imagery_sucesso(self):
        result = ws.nasa_earth_imagery(-22.9, -43.1)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["content_type"], "image/png")
        self.assertEqual(result["size_bytes"], len(b"\x89PNG\r\n\x1a\nfake-image-bytes"))
        self.assertEqual(result["sha256"], "a" * 64)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"NASA_API_KEY": ""}):
            result = ws.nasa_apod()
        self.assertFalse(result["ok"])
        self.assertIn("NASA_API_KEY", result["error"])

    def test_datas_invalidas_levantam(self):
        with self.assertRaises(ValidationError):
            ws.nasa_apod(on_date="07/12/2026")
        with self.assertRaises(ValidationError):
            ws.nasa_neo_feed("2026-12-08", "2026-12-07")
        with self.assertRaises(ValidationError):
            ws.nasa_neo_feed("2026-12-01", "2026-12-10")
        with self.assertRaises(ValidationError):
            ws.nasa_earth_imagery(-22.9, -43.1, on_date="2026-13-01")

    def test_mars_parametros_invalidos_levantam(self):
        with self.assertRaises(ValidationError):
            ws.nasa_mars_photos("ingenuity", sol=1)
        with self.assertRaises(ValidationError):
            ws.nasa_mars_photos("curiosity")
        with self.assertRaises(ValidationError):
            ws.nasa_mars_photos("curiosity", sol=-1)
        with self.assertRaises(ValidationError):
            ws.nasa_mars_photos("curiosity", sol=1, camera="SELFIE")
        with self.assertRaises(ValidationError):
            ws.nasa_mars_photos("curiosity", sol=1, limit=26)


class TestNasaRateLimit(_WeatherSpaceTestCase):
    routes = {"https://api.nasa.gov": (429, None, {"retry-after": "3600"})}

    def test_429_registra_retry_after(self):
        result = ws.nasa_apod()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "3600")


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in ws.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(ws.__all__))
        self.assertEqual(len(ws.SOURCES), 8)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in ws.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(ws, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("nws", "metnorway", "awc", "celestrak"):
            self.assertFalse(ws.SOURCES[key]["needs_key"], key)
        for key in ("openweathermap", "n2yo", "spacetrack", "nasa"):
            self.assertTrue(ws.SOURCES[key]["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(ws.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
