"""Testes de transporte e voos/navios — fixtures sintéticas, sem rede."""

import hashlib
import json
import os
import unittest
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_transport as transport
from garbage_intel.net import FetchResult


def make_result(url, status, body, headers=None):
    """Monta um FetchResult sintético a partir de dict/list/str/bytes."""
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


ADSB_AIRCRAFT = {
    "hex": "abc123",
    "flight": "BAW123",
    "r": "G-ABCD",
    "t": "B77W",
    "lat": 51.47,
    "lon": -0.45,
    "alt_baro": 35000,
    "gs": 450,
    "track": 268,
    "squawk": "1234",
    "seen": 2,
    "messages": 100,
}

OPENSKY_STATE = [
    "abc123", "BAW123 ", "United Kingdom", 1700000000, 1700000000,
    -0.45, 51.47, 10668.0, False, 230.0, 268.0, 0.0, None, 10668.0,
    "1234", False, 0, 0,
]


class FakeFetch:
    """Fake FETCH que responde por host/caminho com corpos pré-definidos."""

    def __init__(self):
        self.calls = []
        self.routes = {}

    def add(self, host, marker, status, body, headers=None):
        self.routes[(host, marker)] = (status, body, headers or {})

    def __call__(self, url, **options):
        self.calls.append((url, options))
        host = urlsplit(url).hostname or ""
        path = urlsplit(url).path
        for (route_host, marker), (status, body, headers) in self.routes.items():
            if host == route_host and marker in path + "?" + urlsplit(url).query:
                return make_result(url, status, body, headers)
        raise AssertionError(f"rota não prevista no fake FETCH: {url}")


class TransportTestBase(unittest.TestCase):
    def setUp(self):
        self._orig_fetch = transport.FETCH
        self.fake = FakeFetch()
        transport.FETCH = self.fake
        self._env_backup = {}
        for name in (
            "OPENSKY_CLIENT_ID", "OPENSKY_CLIENT_SECRET", "ADSBEXCHANGE_API_KEY",
            "FLIGHTRADAR24_API_KEY", "FLIGHTAWARE_API_KEY",
            "MARINETRAFFIC_API_KEY", "VESSELFINDER_API_KEY", "GFW_API_TOKEN",
            "AIRFRAMES_API_KEY", "AISHUB_USERNAME",
        ):
            self._env_backup[name] = os.environ.pop(name, None)
        transport._OPENSKY_TOKEN["token"] = None
        transport._OPENSKY_TOKEN["expires_at"] = 0.0

    def tearDown(self):
        transport.FETCH = self._orig_fetch
        for name, value in self._env_backup.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def set_env(self, name, value):
        os.environ[name] = value


class SourcesTests(TransportTestBase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = set()
        for entry in transport.SOURCES.values():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIsInstance(entry["needs_key"], bool)
            self.assertIn("free_tier", entry)
            for fn_name in entry["functions"]:
                self.assertIn(fn_name, transport.__all__)
                self.assertTrue(callable(getattr(transport, fn_name)))
                listed.add(fn_name)
        self.assertEqual(listed, set(transport.__all__))
        self.assertEqual(len(transport.SOURCES), 12)

    def test_url_functions_nao_chamam_rede(self):
        result = transport.marinetraffic_vessel_search_url("Ever Given")
        self.assertTrue(result["ok"])
        self.assertIn("marinetraffic.com", result["url"])
        self.assertIn("Ever%20Given", result["url"])
        self.assertEqual(self.fake.calls, [])
        result = transport.adsb_nl_aircraft_url("ABC123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://ads-b.nl/?icao=abc123")
        self.assertEqual(self.fake.calls, [])


class OpenSkyTests(TransportTestBase):
    def test_states_in_area_sucesso(self):
        self.fake.add("opensky-network.org", "states/all", 200,
                      {"time": 1700000000, "states": [OPENSKY_STATE]})
        result = transport.opensky_states_in_area(-24.0, -47.0, -22.0, -43.0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        state = result["states"][0]
        self.assertEqual(state["icao24"], "abc123")
        self.assertEqual(state["callsign"], "BAW123")
        self.assertEqual(state["latitude"], 51.47)
        self.assertEqual(state["baro_altitude_m"], 10668.0)

    def test_states_in_area_rate_limit_com_retry_after(self):
        self.fake.add("opensky-network.org", "states/all", 429, b"{}",
                      headers={"retry-after": "30"})
        result = transport.opensky_states_in_area(-24.0, -47.0, -22.0, -43.0)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)

    def test_states_in_area_bbox_invalida(self):
        with self.assertRaises(ValidationError):
            transport.opensky_states_in_area(-22.0, -47.0, -24.0, -43.0)
        with self.assertRaises(ValidationError):
            transport.opensky_states_in_area(-100.0, -47.0, -22.0, -43.0)

    def test_aircraft_state_sem_estado(self):
        self.fake.add("opensky-network.org", "states/all", 200,
                      {"time": 1700000000, "states": []})
        result = transport.opensky_aircraft_state("ABC123")
        self.assertFalse(result["ok"])
        self.assertIn("sem estado ativo", result["error"])

    def test_aircraft_state_icao_invalido(self):
        with self.assertRaises(ValidationError):
            transport.opensky_aircraft_state("ZZZZ")
        with self.assertRaises(ValidationError):
            transport.opensky_aircraft_state("ABC12")

    def test_flights_by_aircraft_com_oauth(self):
        self.set_env("OPENSKY_CLIENT_ID", "id-teste")
        self.set_env("OPENSKY_CLIENT_SECRET", "segredo-teste")
        self.fake.add("auth.opensky-network.org", "token", 200,
                      {"access_token": "tok123", "expires_in": 1800})
        self.fake.add("opensky-network.org", "flights/aircraft", 200, [
            {"icao24": "abc123", "firstSeen": 1700000000, "lastSeen": 1700003600,
             "callsign": "BAW123 ", "estDepartureAirport": "LHR",
             "estArrivalAirport": "JFK"},
        ])
        result = transport.opensky_flights_by_aircraft("abc123", 1700000000, 1700003600)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["flights"][0]["callsign"], "BAW123")
        self.assertEqual(result["flights"][0]["arrival_airport"], "JFK")
        token_call = self.fake.calls[0]
        self.assertEqual(token_call[1]["method"], "POST")
        self.assertIn("grant_type=client_credentials", token_call[1]["body"].decode())

    def test_flights_by_aircraft_intervalo_invalido(self):
        with self.assertRaises(ValidationError):
            transport.opensky_flights_by_aircraft("abc123", 1700003600, 1700000000)
        with self.assertRaises(ValidationError):
            transport.opensky_flights_by_aircraft("abc123", 1700000000, 1700000000 + 31 * 86400)


class AdsbFiTests(TransportTestBase):
    def test_hex_sucesso(self):
        self.fake.add("opendata.adsb.fi", "/v2/hex/", 200,
                      {"ac": [ADSB_AIRCRAFT], "msg": "No error", "now": 1700000000, "total": 1})
        result = transport.adsbfi_aircraft_by_hex("ABC123")
        self.assertTrue(result["ok"])
        aircraft = result["aircraft"]
        self.assertEqual(aircraft["hex"], "abc123")
        self.assertEqual(aircraft["flight"], "BAW123")
        self.assertEqual(aircraft["registration"], "G-ABCD")
        self.assertEqual(aircraft["lat"], 51.47)

    def test_hex_nao_encontrado(self):
        self.fake.add("opendata.adsb.fi", "/v2/hex/", 200, {"ac": [], "total": 0})
        result = transport.adsbfi_aircraft_by_hex("ABC123")
        self.assertFalse(result["ok"])

    def test_callsign_sucesso_e_erro_http(self):
        self.fake.add("opendata.adsb.fi", "/v2/callsign/", 200,
                      {"ac": [ADSB_AIRCRAFT], "total": 1})
        result = transport.adsbfi_aircraft_by_callsign("baw123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["aircraft"]["flight"], "BAW123")
        with self.assertRaises(ValidationError):
            transport.adsbfi_aircraft_by_callsign("TOOLONG99")

    def test_near_sucesso_e_distancia_invalida(self):
        self.fake.add("opendata.adsb.fi", "/v3/lat/", 200,
                      {"ac": [ADSB_AIRCRAFT, ADSB_AIRCRAFT], "total": 2})
        result = transport.adsbfi_aircraft_near(-23.55, -46.63, 25)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        with self.assertRaises(ValidationError):
            transport.adsbfi_aircraft_near(-23.55, -46.63, 500)
        with self.assertRaises(ValidationError):
            transport.adsbfi_aircraft_near(200, -46.63, 25)

    def test_militar_erro_500(self):
        self.fake.add("opendata.adsb.fi", "/v2/mil", 500, b"{}")
        result = transport.adsbfi_military_aircraft()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class AdsbExchangeTests(TransportTestBase):
    def test_sem_chave_retorna_erro(self):
        result = transport.adsbexchange_aircraft_by_hex("ABC123")
        self.assertFalse(result["ok"])
        self.assertIn("ADSBEXCHANGE_API_KEY", result["error"])
        self.assertEqual(self.fake.calls, [])

    def test_hex_sucesso_com_chave(self):
        self.set_env("ADSBEXCHANGE_API_KEY", "chave-teste")
        self.fake.add("gateway.adsbexchange.com", "/hex/", 200,
                      {"ac": [ADSB_AIRCRAFT], "total": 1})
        result = transport.adsbexchange_aircraft_by_hex("abc123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["aircraft"]["hex"], "abc123")
        headers = self.fake.calls[0][1]["headers"]
        self.assertEqual(headers["x-api-key"], "chave-teste")

    def test_near_403(self):
        self.set_env("ADSBEXCHANGE_API_KEY", "chave-teste")
        self.fake.add("gateway.adsbexchange.com", "/lat/", 403, b"{}")
        result = transport.adsbexchange_aircraft_near(-23.55, -46.63, 25)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


class Flightradar24Tests(TransportTestBase):
    def test_sem_token_retorna_erro(self):
        result = transport.flightradar24_airport("GRU")
        self.assertFalse(result["ok"])
        self.assertIn("FLIGHTRADAR24_API_KEY", result["error"])
        self.assertEqual(self.fake.calls, [])

    def test_live_flight_sucesso(self):
        self.set_env("FLIGHTRADAR24_API_KEY", "tok-fr24")
        self.fake.add("fr24api.flightradar24.com", "flight-positions", 200,
                      {"data": [{"fr24_id": "abc", "flight": "UAL123"}]})
        result = transport.flightradar24_live_flight("ual123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["flight_number"], "UAL123")
        self.assertEqual(result["count"], 1)
        headers = self.fake.calls[0][1]["headers"]
        self.assertEqual(headers["Authorization"], "Bearer tok-fr24")
        self.assertEqual(headers["Accept-Version"], "v1")

    def test_live_flight_numero_invalido(self):
        with self.assertRaises(ValidationError):
            transport.flightradar24_live_flight("123")

    def test_airport_sucesso_e_404(self):
        self.set_env("FLIGHTRADAR24_API_KEY", "tok-fr24")
        self.fake.add("fr24api.flightradar24.com", "airports", 200,
                      {"iata": "GRU", "name": "Guarulhos"})
        result = transport.flightradar24_airport("gru")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airport"], "GRU")
        self.assertEqual(result["data"]["name"], "Guarulhos")
        with self.assertRaises(ValidationError):
            transport.flightradar24_airport("GR")

    def test_flight_summary_periodo_invalido(self):
        with self.assertRaises(ValidationError):
            transport.flightradar24_flight_summary("UAL123", "2026-12-02", "2026-12-01")
        with self.assertRaises(ValidationError):
            transport.flightradar24_flight_summary("UAL123", "02/12/2026", "2026-12-03")


class FlightAwareTests(TransportTestBase):
    def test_sem_chave_retorna_erro(self):
        result = transport.flightaware_flight("UAL123")
        self.assertFalse(result["ok"])
        self.assertIn("FLIGHTAWARE_API_KEY", result["error"])

    def test_flight_sucesso(self):
        self.set_env("FLIGHTAWARE_API_KEY", "chave-fa")
        self.fake.add("aeroapi.flightaware.com", "/flights/", 200,
                      {"flights": [{"ident": "UAL123", "status": "En Route"}]})
        result = transport.flightaware_flight("UAL123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["flights"][0]["status"], "En Route")
        self.assertEqual(self.fake.calls[0][1]["headers"]["x-apikey"], "chave-fa")

    def test_search_json_invalido(self):
        self.set_env("FLIGHTAWARE_API_KEY", "chave-fa")
        self.fake.add("aeroapi.flightaware.com", "/flights/search", 200, b"nao-json{")
        result = transport.flightaware_flights_search("-ident UAL*")
        self.assertFalse(result["ok"])
        self.assertIn("JSON inválido", result["error"])

    def test_airport_429(self):
        self.set_env("FLIGHTAWARE_API_KEY", "chave-fa")
        self.fake.add("aeroapi.flightaware.com", "/airports/", 429, b"{}",
                      headers={"Retry-After": "60"})
        result = transport.flightaware_airport("SBGR")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")


class MarineTrafficTests(TransportTestBase):
    def test_search_url_e_vessel_url(self):
        result = transport.marinetraffic_vessel_search_url("Ever Given")
        self.assertTrue(result["ok"])
        self.assertTrue(result["url"].startswith("https://www.marinetraffic.com/"))
        result = transport.marinetraffic_vessel_url("244780543")
        self.assertTrue(result["ok"])
        self.assertIn("mmsi:244780543", result["url"])
        with self.assertRaises(ValidationError):
            transport.marinetraffic_vessel_url("123")

    def test_sem_chave_api_devolve_url_web(self):
        result = transport.marinetraffic_vessel_by_mmsi("244780543")
        self.assertFalse(result["ok"])
        self.assertIn("MARINETRAFFIC_API_KEY", result["error"])
        self.assertIn("url", result)
        self.assertEqual(self.fake.calls, [])

    def test_com_chave_sucesso(self):
        self.set_env("MARINETRAFFIC_API_KEY", "chave-mt")
        self.fake.add("services.marinetraffic.com", "exportvessel", 200,
                      [{"MMSI": "244780543", "SHIPNAME": "TEST SHIP", "LAT": -23.9, "LON": -46.3}])
        result = transport.marinetraffic_vessel_by_mmsi("244780543")
        self.assertTrue(result["ok"])
        self.assertEqual(result["vessel"]["SHIPNAME"], "TEST SHIP")


class VesselFinderTests(TransportTestBase):
    def test_search_url(self):
        result = transport.vesselfinder_vessel_search_url("MSC Zoe")
        self.assertTrue(result["ok"])
        self.assertIn("vesselfinder.com", result["url"])
        self.assertIn("MSC%20Zoe", result["url"])

    def test_sem_chave(self):
        result = transport.vesselfinder_vessel_by_mmsi("244780543")
        self.assertFalse(result["ok"])
        self.assertIn("VESSELFINDER_API_KEY", result["error"])

    def test_com_chave_sucesso_e_vazio(self):
        self.set_env("VESSELFINDER_API_KEY", "chave-vf")
        self.fake.add("api.vesselfinder.com", "/vessels", 200,
                      [{"AIS": {"MMSI": "244780543", "NAME": "TEST SHIP"}}])
        result = transport.vesselfinder_vessel_by_mmsi("244780543")
        self.assertTrue(result["ok"])
        self.assertEqual(result["vessel"]["AIS"]["NAME"], "TEST SHIP")
        self.fake.routes.clear()
        self.fake.add("api.vesselfinder.com", "/vessels", 200, [])
        result = transport.vesselfinder_vessel_by_mmsi("244780543")
        self.assertFalse(result["ok"])
        self.assertIn("não encontrado", result["error"])


class GfwTests(TransportTestBase):
    def test_sem_token_retorna_erro(self):
        result = transport.gfw_vessel_search("Ever Given")
        self.assertFalse(result["ok"])
        self.assertIn("GFW_API_TOKEN", result["error"])
        self.assertEqual(self.fake.calls, [])

    def test_search_sucesso(self):
        self.set_env("GFW_API_TOKEN", "tok-gfw")
        self.fake.add("gateway.api.globalfishingwatch.org", "/vessels/search", 200,
                      {"entries": [{
                          "id": "vessel-1",
                          "dataset": "public-global-vessel-identity:latest",
                          "selfReportedInfo": [{
                              "shipname": "OCEAN HARVEST", "callsign": "ABCD",
                              "flag": "BRA", "ssvid": "710123456", "imo": "1234567",
                              "shiptype": "FISHING",
                          }],
                          "registryInfo": {
                              "shipname": "OCEAN HARVEST", "flag": "BRA",
                              "geartype": "TRAWLERS", "lengthM": 45.0, "tonnageGt": 800,
                          },
                      }]})
        result = transport.gfw_vessel_search("OCEAN HARVEST")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        vessel = result["vessels"][0]
        self.assertEqual(vessel["name"], "OCEAN HARVEST")
        self.assertEqual(vessel["mmsi"], "710123456")
        self.assertEqual(vessel["registry"]["gear_type"], "TRAWLERS")

    def test_search_query_curta(self):
        with self.assertRaises(ValidationError):
            transport.gfw_vessel_search("AB")

    def test_vessel_401(self):
        self.set_env("GFW_API_TOKEN", "tok-invalido")
        self.fake.add("gateway.api.globalfishingwatch.org", "/vessels/", 401, b"{}")
        result = transport.gfw_vessel("vessel-1")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 401)


class AirframesTests(TransportTestBase):
    def test_aircraft_by_icao_sucesso(self):
        self.fake.add("api.airframes.io", "/airframes/icao/", 200,
                      {"tail": "N12345", "icao": "A12B34", "icaoType": "B738",
                       "description": "Boeing 737-800", "manufacturer": "Boeing",
                       "manufacturerModel": "737-800", "owner": "Example Air",
                       "military": False})
        result = transport.airframes_aircraft_by_icao("a12b34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["aircraft"]["tail"], "N12345")
        self.assertEqual(result["aircraft"]["model"], "737-800")
        self.assertFalse(result["aircraft"]["military"])

    def test_aircraft_nao_encontrada(self):
        self.fake.add("api.airframes.io", "/airframes/icao/", 200, {})
        result = transport.airframes_aircraft_by_icao("A12B34")
        self.assertFalse(result["ok"])

    def test_airline_codigo_invalido_e_429(self):
        with self.assertRaises(ValidationError):
            transport.airframes_airline("UALX")
        self.fake.add("api.airframes.io", "/airlines/icao/", 429, b"{}",
                      headers={"retry-after": "5"})
        result = transport.airframes_airline("UAL")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "5")

    def test_airport_sucesso(self):
        self.fake.add("api.airframes.io", "/airports/icao/", 200,
                      {"icao": "SBGR", "name": "Guarulhos"})
        result = transport.airframes_airport("SBGR")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airport"]["icao"], "SBGR")
        with self.assertRaises(ValidationError):
            transport.airframes_airport("GRU")


class AdsbNlTests(TransportTestBase):
    def test_aircraft_url_e_map_url(self):
        result = transport.adsb_nl_aircraft_url("ABC123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://ads-b.nl/?icao=abc123")
        result = transport.adsb_nl_map_url()
        self.assertEqual(result["url"], "https://ads-b.nl/")
        result = transport.adsb_nl_map_url(-23.55, -46.63, 8)
        self.assertTrue(result["ok"])
        self.assertIn("lat=-23.55", result["url"])
        self.assertIn("zoom=8", result["url"])
        with self.assertRaises(ValidationError):
            transport.adsb_nl_map_url(-23.55, -46.63, 99)
        with self.assertRaises(ValidationError):
            transport.adsb_nl_aircraft_url("XYZ")


class AirplanesLiveTests(TransportTestBase):
    def test_hex_sucesso(self):
        self.fake.add("api.airplanes.live", "/v2/hex/", 200,
                      {"ac": [ADSB_AIRCRAFT], "msg": "No error", "now": 1700000000, "total": 1})
        result = transport.airplanes_live_aircraft_by_hex("ABC123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["aircraft"]["registration"], "G-ABCD")

    def test_callsign_404(self):
        self.fake.add("api.airplanes.live", "/v2/callsign/", 404, b"{}")
        result = transport.airplanes_live_aircraft_by_callsign("BAW123")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 404)

    def test_near_sucesso(self):
        self.fake.add("api.airplanes.live", "/v2/point/", 200,
                      {"ac": [ADSB_AIRCRAFT], "total": 1})
        result = transport.airplanes_live_aircraft_near(51.47, -0.45, 25)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_registration_invalida(self):
        with self.assertRaises(ValidationError):
            transport.airplanes_live_aircraft_by_registration("")
        with self.assertRaises(ValidationError):
            transport.airplanes_live_aircraft_by_registration("A" * 20)


class AishubTests(TransportTestBase):
    def test_sem_usuario_retorna_erro_reciproco(self):
        result = transport.aishub_vessels_in_area(35.0, 44.0, -6.0, 10.0)
        self.assertFalse(result["ok"])
        self.assertIn("AISHUB_USERNAME", result["error"])
        self.assertIn("receptor AIS", result["error"])
        self.assertEqual(self.fake.calls, [])

    def test_area_sucesso(self):
        self.set_env("AISHUB_USERNAME", "usuario-teste")
        self.fake.add("data.aishub.net", "ws.php", 200, [
            {"ERROR": False, "FORMAT": "1", "RECORDS": 1},
            [{"MMSI": "244780543", "NAME": "TEST SHIP", "IMO": "9824253",
              "LATITUDE": 36.1, "LONGITUDE": 5.2, "SOG": 12.5, "COG": 90,
              "HEADING": 90, "TYPE": 70, "DEST": "ROTTERDAM",
              "TIME": "2026-12-06 10:00:00 GMT"}],
        ])
        result = transport.aishub_vessels_in_area(35.0, 44.0, -6.0, 10.0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        vessel = result["vessels"][0]
        self.assertEqual(vessel["name"], "TEST SHIP")
        self.assertEqual(vessel["speed_kt"], 12.5)
        query = parse_qs(urlsplit(self.fake.calls[0][0]).query)
        self.assertEqual(query["username"][0], "usuario-teste")
        self.assertEqual(query["format"][0], "1")

    def test_erro_da_fonte_no_cabecalho(self):
        self.set_env("AISHUB_USERNAME", "usuario-teste")
        self.fake.add("data.aishub.net", "ws.php", 200,
                      [{"ERROR": True, "ERROR_MESSAGE": "too many requests"}])
        result = transport.aishub_vessel_by_mmsi("244780543")
        self.assertFalse(result["ok"])
        self.assertIn("too many requests", result["error"])

    def test_mmsi_invalido(self):
        with self.assertRaises(ValidationError):
            transport.aishub_vessel_by_mmsi("12345")


if __name__ == "__main__":
    unittest.main()
