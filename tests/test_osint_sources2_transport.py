"""Testes dos conectores OSINT de transporte (área 19.10) — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_transport.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_transport as transport
from garbage_intel.net import FetchResult

ALL_KEYS = {
    "AVIATIONSTACK_API_KEY": "test-aviationstack-key",
    "AIRLABS_API_KEY": "test-airlabs-key",
    "AERODATABOX_API_KEY": "test-aerodatabox-key",
    "TRANSITLAND_API_KEY": "test-transitland-key",
    "MOBILITYDATA_API_KEY": "test-mobilitydata-key",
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
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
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


class _TransportTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = transport.FETCH
        self.stub = _StubFetch(self.routes)
        transport.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        transport.FETCH = self._orig_fetch


# --- Fixtures ---------------------------------------------------------------

AVIATIONSTACK_FLIGHT = {
    "flight_date": "2026-12-07",
    "flight_status": "active",
    "departure": {"airport": "Guarulhos Intl", "iata": "GRU",
                  "scheduled": "2026-12-07T08:30:00+00:00",
                  "estimated": "2026-12-07T08:35:00+00:00", "actual": None,
                  "terminal": "2", "gate": "205"},
    "arrival": {"airport": "Congonhas", "iata": "CGH",
                "scheduled": "2026-12-07T09:35:00+00:00",
                "estimated": "2026-12-07T09:40:00+00:00", "actual": None,
                "terminal": None, "gate": None},
    "airline": {"name": "LATAM Airlines", "iata": "LA", "icao": "LAN"},
    "flight": {"number": "8012", "iata": "LA8012", "icao": "LAN8012"},
    "aircraft": {"registration": "PT-XYZ", "iata": "A320"},
}

AVIATIONSTACK_AIRPORT = {
    "iata_code": "GRU", "icao_code": "SBGR",
    "airport_name": "Guarulhos Intl", "city_iata_code": "SAO",
    "country_name": "Brazil", "country_iso2": "BR",
    "latitude": "-23.4356", "longitude": "-46.4731",
    "timezone": "America/Sao_Paulo", "gmt": "-3",
}

AIRLABS_FLIGHT = {
    "flight_iata": "LA8012", "flight_icao": "LAN8012", "flight_number": "8012",
    "airline_iata": "LA", "airline_icao": "LAN",
    "dep_iata": "GRU", "dep_time": "2026-12-07 08:30",
    "dep_estimated": "2026-12-07 08:35", "dep_actual": None,
    "arr_iata": "CGH", "arr_time": "2026-12-07 09:35",
    "arr_estimated": "2026-12-07 09:40", "arr_actual": None,
    "status": "en-route", "aircraft_icao": "A320", "reg_number": "PT-XYZ",
    "lat": -23.5, "lng": -46.4, "alt": 35000, "speed": 450, "dir": 180,
    "squawk": "1234",
}

AERODATABOX_FLIGHT = {
    "number": "LA8012", "status": "EnRoute",
    "airline": {"name": "LATAM Airlines"},
    "departure": {"airport": {"iata": "GRU", "name": "Guarulhos Intl"},
                  "scheduledTime": {"local": "2026-12-07 08:30"},
                  "actualTime": {"local": "2026-12-07 08:35"},
                  "terminal": "2", "gate": "205"},
    "arrival": {"airport": {"iata": "CGH", "name": "Congonhas"},
                "scheduledTime": {"local": "2026-12-07 09:35"},
                "actualTime": {"local": None},
                "terminal": None, "gate": None},
    "aircraft": {"model": "Airbus A320", "reg": "PT-XYZ"},
}

ADSBLOL_AIRCRAFT = {
    "hex": "e4000a", "flight": "LA8012 ", "r": "PT-XYZ", "t": "A320",
    "lat": -23.5, "lon": -46.4, "alt_baro": 35000, "alt_geom": 35100,
    "gs": 450, "track": 180.5, "squawk": "1234", "emergency": "none",
    "category": "A3", "seen": 1.2,
}

TRANSITLAND_STOP = {
    "onestop_id": "s-9q8y-testestop",
    "stop_name": "Estação Teste",
    "geometry": {"type": "Point", "coordinates": [-46.6, -23.5]},
    "wheelchair_boarding": 1,
    "operators": [{"onestop_id": "o-9q8y-testeoperadora"}],
}

TRANSITLAND_DEPARTURE = {
    "departure_time": "08:35:00", "arrival_time": "09:05:00",
    "trip": {"route": {"onestop_id": "r-9q8y-teste",
                       "route_short_name": "100",
                       "route_long_name": "Centro - Aeroporto"},
             "trip_headsign": "Aeroporto"},
    "service_date": "2026-12-07", "stop_headsign": "Aeroporto",
}

TRANSITLAND_ROUTE = {
    "onestop_id": "r-9q8y-teste", "route_short_name": "100",
    "route_long_name": "Centro - Aeroporto", "route_type": 3,
    "route_color": "000000",
    "operator": {"onestop_id": "o-9q8y-testeoperadora", "name": "Operadora Teste"},
}

MOBILITYDATA_FEED = {
    "id": "mdb-123", "data_type": "gtfs", "provider": "Operadora Teste",
    "feed_name": "Feed Teste", "feed_contact_email": "contato@example.com",
    "source_info": "https://example.com/gtfs.zip", "country_code": "BR",
    "locations": [{"country_code": "BR", "subdivision_name": "São Paulo",
                   "municipality": "São Paulo"}],
    "urls": {"static_current": "https://example.com/gtfs.zip"},
    "status": "active",
}

GBFS_INDEX = {
    "last_updated": 1700000000, "ttl": 10, "version": "2.3",
    "data": {"en": {"feeds": [
        {"name": "station_information",
         "url": "https://gbfs.example.com/station_information.json"},
        {"name": "station_status",
         "url": "https://gbfs.example.com/station_status.json"},
    ]}},
}

GBFS_STATUS = {
    "last_updated": 1700000000, "ttl": 10, "version": "2.3",
    "data": {"stations": [
        {"station_id": "1", "num_bikes_available": 5,
         "num_docks_available": 3, "num_bikes_disabled": 0,
         "num_docks_disabled": 0, "is_installed": 1, "is_renting": 1,
         "is_returning": 1, "last_reported": 1700000000},
    ]},
}

OURAIRPORTS_CSV = (
    "id,ident,type,name,latitude_deg,longitude_deg,elevation_ft,continent,"
    "iso_country,iso_region,municipality,scheduled_service,gps_code,"
    "iata_code,local_code,home_link,wikipedia_link,keywords\n"
    "1,SBGR,large_airport,Guarulhos Intl,-23.4356,-46.4731,2459,SA,BR,BR-SP,"
    "São Paulo,1,SBGR,GRU,,https://example.com,https://example.com,\n"
    "2,SBSP,medium_airport,Congonhas,-23.6261,-46.6554,2631,SA,BR,BR-SP,"
    "São Paulo,1,SBSP,CGH,,https://example.com,https://example.com,\n"
).encode("utf-8")

OPENFLIGHTS_AIRPORTS = (
    '1,"Guarulhos Intl","Sao Paulo","Brazil","GRU","SBGR",-23.4356,-46.4731,'
    '2459,-3,"S","America/Sao_Paulo","airport","OurAirports"\n'
    '2,"Congonhas","Sao Paulo","Brazil","CGH","SBSP",-23.6261,-46.6554,'
    '2631,-3,"S","America/Sao_Paulo","airport","OurAirports"\n'
).encode("utf-8")

OPENFLIGHTS_AIRLINES = (
    '1,"LATAM Airlines",\\N,"LA","LAN","LAN","Brazil","Y"\n'
    '2,"Gol Linhas Aereas",\\N,"G3","GLO","GOL","Brazil","Y"\n'
).encode("utf-8")

OPENFLIGHTS_ROUTES = (
    "LA,1,GRU,1,CGH,2,,0,320\n"
    "G3,2,GRU,1,SSA,3,,0,73H\n"
).encode("utf-8")


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_iata_valido_e_invalido(self):
        self.assertEqual(transport._require_iata("gru"), "GRU")
        with self.assertRaises(ValidationError):
            transport._require_iata("GR")
        with self.assertRaises(ValidationError):
            transport._require_iata("GRU1")

    def test_icao24_valido_e_invalido(self):
        self.assertEqual(transport._require_icao24("E4000A"), "e4000a")
        with self.assertRaises(ValidationError):
            transport._require_icao24("xyz")
        with self.assertRaises(ValidationError):
            transport._require_icao24("e4000")

    def test_callsign_valido_e_invalido(self):
        self.assertEqual(transport._require_callsign("la8012"), "LA8012")
        with self.assertRaises(ValidationError):
            transport._require_callsign("AB")
        with self.assertRaises(ValidationError):
            transport._require_callsign("LA-8012")

    def test_numero_voo_valido_e_invalido(self):
        self.assertEqual(transport._require_flight_number("la 8012"), "LA8012")
        with self.assertRaises(ValidationError):
            transport._require_flight_number("8012")
        with self.assertRaises(ValidationError):
            transport._require_flight_number("L8012")

    def test_data_valida_e_invalida(self):
        self.assertEqual(transport._require_date("2026-12-07"), "2026-12-07")
        with self.assertRaises(ValidationError):
            transport._require_date("07/12/2026")
        with self.assertRaises(ValidationError):
            transport._require_date("2026-13-01")

    def test_lat_lon_validos_e_invalidos(self):
        self.assertEqual(transport._require_lat_lon(-23.5, -46.4), (-23.5, -46.4))
        with self.assertRaises(ValidationError):
            transport._require_lat_lon(91, 0)
        with self.assertRaises(ValidationError):
            transport._require_lat_lon(0, 181)
        with self.assertRaises(ValidationError):
            transport._require_lat_lon("abc", 0)

    def test_feed_url_valida_e_invalida(self):
        url, host = transport._validate_feed_url("https://gbfs.example.com/gbfs.json")
        self.assertEqual(host, "gbfs.example.com")
        with self.assertRaises(ValidationError):
            transport._validate_feed_url("http://gbfs.example.com/gbfs.json")
        with self.assertRaises(ValidationError):
            transport._validate_feed_url("https://user:pass@gbfs.example.com/gbfs.json")
        with self.assertRaises(ValidationError):
            transport._validate_feed_url("https://localhost/gbfs.json")


# --- AviationStack ----------------------------------------------------------

def _aviationstack_dispatch(url: str):
    if "/flights" in url:
        return 200, {"pagination": {"total": 1}, "data": [AVIATIONSTACK_FLIGHT]}, {}
    if "/airports" in url:
        return 200, {"pagination": {"total": 1}, "data": [AVIATIONSTACK_AIRPORT]}, {}
    if "/routes" in url:
        return 200, {"pagination": {"total": 1}, "data": [
            {"departure_iata": "GRU", "arrival_iata": "CGH",
             "airline_name": "LATAM Airlines", "airline_iata": "LA",
             "flight_number": "8012"},
        ]}, {}
    return 200, {"pagination": {"total": 0}, "data": []}, {}


class TestAviationStack(_TransportTestCase):
    routes = {"http://api.aviationstack.com/v1/": _aviationstack_dispatch}

    def test_flight_status_sucesso(self):
        result = transport.aviationstack_flight_status("LA8012")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "aviationstack")
        flight = result["flights"][0]
        self.assertEqual(flight["flight_iata"], "LA8012")
        self.assertEqual(flight["departure_iata"], "GRU")
        self.assertEqual(flight["arrival_iata"], "CGH")
        self.assertEqual(flight["flight_status"], "active")
        self.assertIn("http_only_warning", result)
        url, kwargs = self.stub.calls[-1]
        self.assertTrue(url.startswith("http://api.aviationstack.com"))
        self.assertTrue(kwargs.get("allow_http"))
        self.assertIn("api.aviationstack.com", kwargs["allowed_hosts"])
        self.assertIn("access_key=test-aviationstack-key", url)

    def test_flight_status_com_data(self):
        result = transport.aviationstack_flight_status("LA8012", date="2026-12-07")
        self.assertTrue(result["ok"])
        self.assertIn("flight_date=2026-12-07", self.stub.calls[-1][0])

    def test_airport_sucesso(self):
        result = transport.aviationstack_airport("GRU")
        self.assertTrue(result["ok"])
        airport = result["airports"][0]
        self.assertEqual(airport["airport_name"], "Guarulhos Intl")
        self.assertAlmostEqual(airport["latitude"], -23.4356)
        self.assertIn("http_only_warning", result)

    def test_routes_sucesso(self):
        result = transport.aviationstack_routes("GRU", arr_iata="CGH")
        self.assertTrue(result["ok"])
        self.assertEqual(result["routes"][0]["airline_iata"], "LA")
        self.assertIn("arr_iata=CGH", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"AVIATIONSTACK_API_KEY": ""}):
            result = transport.aviationstack_flight_status("LA8012")
        self.assertFalse(result["ok"])
        self.assertIn("AVIATIONSTACK_API_KEY", result["error"])

    def test_voo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aviationstack_flight_status("8012")

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aviationstack_flight_status("LA8012", date="07/12/2026")

    def test_iata_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aviationstack_airport("GR")


class TestAviationStackRateLimit(_TransportTestCase):
    routes = {"http://api.aviationstack.com/v1/": (
        429, {"error": {"code": 104, "message": "usage limit reached"}},
        {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = transport.aviationstack_flight_status("LA8012")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


class TestAviationStackApiError(_TransportTestCase):
    routes = {"http://api.aviationstack.com/v1/": (
        200, {"error": {"code": 101, "type": "invalid_access_key",
                        "info": "You have not supplied a valid API Access Key."}}, {},
    )}

    def test_erro_da_api_nao_levanta(self):
        result = transport.aviationstack_flight_status("LA8012")
        self.assertFalse(result["ok"])
        self.assertIn("AviationStack", result["error"])


class TestAviationStackInvalidJson(_TransportTestCase):
    routes = {"http://api.aviationstack.com/v1/": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = transport.aviationstack_airport("GRU")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- AirLabs ----------------------------------------------------------------

def _airlabs_dispatch(url: str):
    if "/flights" in url:
        return 200, {"request": {}, "response": [AIRLABS_FLIGHT]}, {}
    if "/schedules" in url:
        return 200, {"request": {}, "response": [AIRLABS_FLIGHT]}, {}
    if "/airports" in url:
        return 200, {"request": {}, "response": [{
            "iata_code": "GRU", "icao_code": "SBGR", "name": "Guarulhos Intl",
            "city": "Sao Paulo", "country_code": "BR",
            "lat": -23.4356, "lng": -46.4731, "timezone": "America/Sao_Paulo",
        }]}, {}
    return 200, {"request": {}, "response": []}, {}


class TestAirLabs(_TransportTestCase):
    routes = {"https://api.airlabs.co/v9/": _airlabs_dispatch}

    def test_flights_sucesso(self):
        result = transport.airlabs_flights(flight_iata="LA8012")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "airlabs")
        flight = result["flights"][0]
        self.assertEqual(flight["lat"], -23.5)
        self.assertEqual(flight["alt"], 35000)
        self.assertEqual(flight["status"], "en-route")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.airlabs.co", kwargs["allowed_hosts"])
        self.assertIn("flight_iata=LA8012", self.stub.calls[-1][0])

    def test_flights_sem_filtro(self):
        result = transport.airlabs_flights()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["flights"]), 1)

    def test_schedules_sucesso(self):
        result = transport.airlabs_schedules("GRU", arr_iata="CGH")
        self.assertTrue(result["ok"])
        self.assertEqual(result["schedules"][0]["dep_iata"], "GRU")
        self.assertIn("dep_iata=GRU", self.stub.calls[-1][0])

    def test_airport_sucesso(self):
        result = transport.airlabs_airport("GRU")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airports"][0]["name"], "Guarulhos Intl")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"AIRLABS_API_KEY": ""}):
            result = transport.airlabs_flights()
        self.assertFalse(result["ok"])
        self.assertIn("AIRLABS_API_KEY", result["error"])

    def test_iata_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.airlabs_schedules("GR")


class TestAirLabsError(_TransportTestCase):
    routes = {"https://api.airlabs.co/v9/": (
        200, {"error": {"code": "wrong_api_key", "message": "wrong api key"}}, {},
    )}

    def test_erro_da_api_nao_levanta(self):
        result = transport.airlabs_flights()
        self.assertFalse(result["ok"])
        self.assertIn("AirLabs", result["error"])


class TestAirLabsForbidden(_TransportTestCase):
    routes = {"https://api.airlabs.co/v9/": (403, {"error": "forbidden"}, {})}

    def test_403_nao_levanta(self):
        result = transport.airlabs_airport("GRU")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- AeroDataBox ------------------------------------------------------------

class TestAeroDataBox(_TransportTestCase):
    routes = {
        "https://aerodatabox.p.rapidapi.com/flights/number/": (
            200, [AERODATABOX_FLIGHT], {},
        ),
        "https://aerodatabox.p.rapidapi.com/flights/airports/iata/": (
            200, {"departures": [AERODATABOX_FLIGHT]}, {},
        ),
    }

    def test_flight_by_number_sucesso(self):
        result = transport.aerodatabox_flight_by_number("LA8012", "2026-12-07")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "aerodatabox")
        self.assertTrue(result["found"])
        flight = result["flights"][0]
        self.assertEqual(flight["number"], "LA8012")
        self.assertEqual(flight["departure_airport_iata"], "GRU")
        self.assertEqual(flight["aircraft_model"], "Airbus A320")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("aerodatabox.p.rapidapi.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["X-RapidAPI-Key"], "test-aerodatabox-key")
        self.assertEqual(kwargs["headers"]["X-RapidAPI-Host"],
                         "aerodatabox.p.rapidapi.com")
        self.assertIn("/flights/number/LA8012/2026-12-07", url)

    def test_airport_flights_sucesso(self):
        result = transport.aerodatabox_airport_flights("GRU", "2026-12-07", "08:30")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["flights"]), 1)
        self.assertIn("/flights/airports/iata/GRU/2026-12-07/08%3A30/Departures",
                      self.stub.calls[-1][0])

    def test_airport_flights_arrivals(self):
        result = transport.aerodatabox_airport_flights(
            "CGH", "2026-12-07", "09:00", direction="Arrivals")
        self.assertTrue(result["ok"])
        self.assertIn("Arrivals", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"AERODATABOX_API_KEY": ""}):
            result = transport.aerodatabox_flight_by_number("LA8012", "2026-12-07")
        self.assertFalse(result["ok"])
        self.assertIn("AERODATABOX_API_KEY", result["error"])

    def test_voo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aerodatabox_flight_by_number("8012", "2026-12-07")

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aerodatabox_flight_by_number("LA8012", "2026/12/07")

    def test_hora_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aerodatabox_airport_flights("GRU", "2026-12-07", "8h30")

    def test_direcao_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.aerodatabox_airport_flights("GRU", "2026-12-07", "08:30",
                                                  direction="Lado")


class TestAeroDataBoxNotFound(_TransportTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = transport.aerodatabox_flight_by_number("LA8012", "2026-12-07")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["flights"], [])


# --- adsb.lol ---------------------------------------------------------------

def _adsblol_dispatch(url: str):
    if url.endswith("/mil"):
        return 200, {"ac": [ADSBLOL_AIRCRAFT], "total": 1}, {}
    return 200, {"ac": [ADSBLOL_AIRCRAFT], "total": 1}, {}


class TestAdsblol(_TransportTestCase):
    routes = {"https://api.adsb.lol/v2/": _adsblol_dispatch}

    def test_by_hex_sucesso(self):
        result = transport.adsblol_aircraft_by_hex("E4000A")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "adsblol")
        self.assertTrue(result["found"])
        self.assertEqual(result["aircraft"]["hex"], "e4000a")
        self.assertEqual(result["aircraft"]["flight"], "LA8012")
        self.assertEqual(result["aircraft"]["alt_baro_ft"], 35000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.adsb.lol", kwargs["allowed_hosts"])
        self.assertIn("/v2/hex/e4000a", self.stub.calls[-1][0])

    def test_by_callsign_sucesso(self):
        result = transport.adsblol_aircraft_by_callsign("LA8012")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["aircraft"]), 1)
        self.assertIn("/v2/callsign/LA8012", self.stub.calls[-1][0])

    def test_near_sucesso(self):
        result = transport.adsblol_aircraft_near(-23.5, -46.4, dist_nm=25)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["aircraft"]), 1)
        self.assertIn("/v2/lat/-23.5/lon/-46.4/dist/25", self.stub.calls[-1][0])

    def test_military_sucesso(self):
        result = transport.adsblol_military_aircraft()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["aircraft"]), 1)
        self.assertTrue(self.stub.calls[-1][0].endswith("/v2/mil"))

    def test_hex_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.adsblol_aircraft_by_hex("xyz")

    def test_callsign_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.adsblol_aircraft_by_callsign("AB")

    def test_distancia_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.adsblol_aircraft_near(-23.5, -46.4, dist_nm=0)
        with self.assertRaises(ValidationError):
            transport.adsblol_aircraft_near(-23.5, -46.4, dist_nm=251)

    def test_coordenada_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.adsblol_aircraft_near(100, -46.4)


class TestAdsblolNotFound(_TransportTestCase):
    routes = {}

    def test_404_by_hex_vira_found_false(self):
        result = transport.adsblol_aircraft_by_hex("e4000a")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertIsNone(result["aircraft"])

    def test_404_by_callsign_vira_lista_vazia(self):
        result = transport.adsblol_aircraft_by_callsign("LA8012")
        self.assertTrue(result["ok"])
        self.assertEqual(result["aircraft"], [])


class TestAdsblolRateLimit(_TransportTestCase):
    routes = {"https://api.adsb.lol/v2/": (
        429, {"error": "rate limited"}, {"retry-after": "30"},
    )}

    def test_429_registra_retry_after(self):
        result = transport.adsblol_military_aircraft()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")


# --- Transitland ------------------------------------------------------------

def _transitland_dispatch(url: str):
    if "/departures" in url:
        return 200, {"stops": [{"departures": [TRANSITLAND_DEPARTURE]}]}, {}
    if "/routes" in url:
        return 200, {"routes": [TRANSITLAND_ROUTE]}, {}
    if "/stops" in url:
        return 200, {"stops": [TRANSITLAND_STOP]}, {}
    return 200, {}, {}


class TestTransitland(_TransportTestCase):
    routes = {"https://api.transit.land/api/v2/rest": _transitland_dispatch}

    def test_stops_near_sucesso(self):
        result = transport.transitland_stops_near(-23.5, -46.6, radius_m=500)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "transitland")
        stop = result["stops"][0]
        self.assertEqual(stop["onestop_id"], "s-9q8y-testestop")
        self.assertEqual(stop["lat"], -23.5)
        self.assertEqual(stop["lon"], -46.6)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.transit.land", kwargs["allowed_hosts"])
        self.assertIn("lat=-23.5", self.stub.calls[-1][0])

    def test_stop_departures_sucesso(self):
        result = transport.transitland_stop_departures("s-9q8y-testestop")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        dep = result["departures"][0]
        self.assertEqual(dep["route_short_name"], "100")
        self.assertEqual(dep["headsign"], "Aeroporto")
        self.assertIn("/stops/s-9q8y-testestop/departures", self.stub.calls[-1][0])

    def test_routes_sucesso(self):
        result = transport.transitland_routes(operator_onestop_id="o-9q8y-testeoperadora")
        self.assertTrue(result["ok"])
        route = result["routes"][0]
        self.assertEqual(route["route_long_name"], "Centro - Aeroporto")
        self.assertIn("operator_onestop_id=o-9q8y-testeoperadora", self.stub.calls[-1][0])

    def test_routes_sem_operadora(self):
        result = transport.transitland_routes()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["routes"]), 1)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"TRANSITLAND_API_KEY": ""}):
            result = transport.transitland_stops_near(-23.5, -46.6)
        self.assertFalse(result["ok"])
        self.assertIn("TRANSITLAND_API_KEY", result["error"])

    def test_raio_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.transitland_stops_near(-23.5, -46.6, radius_m=0)

    def test_onestop_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.transitland_stop_departures("id com espaço")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.transitland_routes(limit=0)


class TestTransitlandNotFound(_TransportTestCase):
    routes = {}

    def test_404_departures_vira_found_false(self):
        result = transport.transitland_stop_departures("s-9q8y-testestop")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["departures"], [])


# --- MobilityData -----------------------------------------------------------

class TestMobilityData(_TransportTestCase):
    routes = {
        "https://api.mobilitydata.org/v1/gtfs/feeds": (
            200, [MOBILITYDATA_FEED], {},
        ),
        "https://api.mobilitydata.org/v1/gbfs/feeds": (
            200, [dict(MOBILITYDATA_FEED, data_type="gbfs")], {},
        ),
    }

    def test_gtfs_feeds_sucesso(self):
        result = transport.mobilitydata_gtfs_feeds(country_code="BR")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "mobilitydata")
        feed = result["feeds"][0]
        self.assertEqual(feed["provider"], "Operadora Teste")
        self.assertEqual(feed["country_code"], "BR")
        self.assertEqual(feed["locations"][0]["municipality"], "São Paulo")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.mobilitydata.org", kwargs["allowed_hosts"])
        self.assertIn("country_code=BR", url)

    def test_gbfs_feeds_sucesso(self):
        result = transport.mobilitydata_gbfs_feeds()
        self.assertTrue(result["ok"])
        self.assertEqual(result["feeds"][0]["data_type"], "gbfs")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"MOBILITYDATA_API_KEY": ""}):
            result = transport.mobilitydata_gtfs_feeds()
        self.assertFalse(result["ok"])
        self.assertIn("MOBILITYDATA_API_KEY", result["error"])

    def test_pais_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.mobilitydata_gtfs_feeds(country_code="BRA")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.mobilitydata_gbfs_feeds(limit=200)


class TestMobilityDataUnauthorized(_TransportTestCase):
    routes = {"https://api.mobilitydata.org/v1/gtfs/feeds": (401, {"error": "unauthorized"}, {})}

    def test_401_nao_levanta(self):
        result = transport.mobilitydata_gtfs_feeds()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 401)


# --- GBFS -------------------------------------------------------------------

class TestGbfs(_TransportTestCase):
    routes = {
        "https://gbfs.example.com/gbfs.json": (200, GBFS_INDEX, {}),
        "https://gbfs.example.com/station_status.json": (200, GBFS_STATUS, {}),
    }

    def test_feed_index_sucesso(self):
        result = transport.gbfs_feed_index("https://gbfs.example.com/gbfs.json")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "gbfs")
        self.assertTrue(result["found"])
        self.assertEqual(len(result["feeds"]), 2)
        self.assertEqual(result["feeds"][0]["name"], "station_information")
        url, kwargs = self.stub.calls[-1]
        # host da URL informada vira o único host permitido da chamada
        self.assertEqual(kwargs["allowed_hosts"], ("gbfs.example.com",))
        self.assertEqual(url, "https://gbfs.example.com/gbfs.json")

    def test_station_status_sucesso(self):
        result = transport.gbfs_station_status("https://gbfs.example.com/station_status.json")
        self.assertTrue(result["ok"])
        station = result["stations"][0]
        self.assertEqual(station["station_id"], "1")
        self.assertEqual(station["num_bikes_available"], 5)
        self.assertEqual(station["num_docks_available"], 3)
        self.assertTrue(station["is_renting"])

    def test_url_http_levanta(self):
        with self.assertRaises(ValidationError):
            transport.gbfs_feed_index("http://gbfs.example.com/gbfs.json")

    def test_url_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            transport.gbfs_station_status("   ")

    def test_url_sem_host_levanta(self):
        with self.assertRaises(ValidationError):
            transport.gbfs_feed_index("https:///gbfs.json")


class TestGbfsNotFound(_TransportTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = transport.gbfs_feed_index("https://gbfs.example.com/gbfs.json")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["feeds"], [])


class TestGbfsInvalidJson(_TransportTestCase):
    routes = {"https://gbfs.example.com/gbfs.json": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = transport.gbfs_feed_index("https://gbfs.example.com/gbfs.json")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- OpenSeaMap -------------------------------------------------------------

class TestOpenSeaMap(unittest.TestCase):
    def test_map_url_sucesso(self):
        result = transport.openseamap_map_url(-23.9, -46.3, zoom=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openseamap")
        self.assertEqual(result["url"],
                         "https://map.openseamap.org/?zoom=10&lat=-23.9&lon=-46.3&layers=B0TFTF")
        self.assertIn("note", result)
        # função pura: não chama FETCH
        self.assertFalse(hasattr(transport, "_called"))

    def test_map_url_zoom_padrao(self):
        result = transport.openseamap_map_url(0, 0)
        self.assertIn("zoom=12", result["url"])

    def test_lat_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            transport.openseamap_map_url(91, 0)

    def test_zoom_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.openseamap_map_url(0, 0, zoom=20)


# --- OurAirports ------------------------------------------------------------

class TestOurAirports(_TransportTestCase):
    routes = {"https://ourairports.com/data/airports.csv": (200, OURAIRPORTS_CSV, {})}

    def test_search_sucesso(self):
        result = transport.ourairports_search("Guarulhos")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "ourairports")
        self.assertEqual(len(result["airports"]), 1)
        airport = result["airports"][0]
        self.assertEqual(airport["iata_code"], "GRU")
        self.assertEqual(airport["iso_country"], "BR")
        self.assertAlmostEqual(airport["latitude_deg"], -23.4356)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("ourairports.com", kwargs["allowed_hosts"])

    def test_search_por_iata(self):
        result = transport.ourairports_search("cgh")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airports"][0]["iata_code"], "CGH")

    def test_search_sem_resultado(self):
        result = transport.ourairports_search("Aeroporto Inexistente Xyz")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airports"], [])

    def test_by_iata_sucesso(self):
        result = transport.ourairports_by_iata("GRU")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["airport"]["name"], "Guarulhos Intl")

    def test_by_iata_nao_encontrado(self):
        result = transport.ourairports_by_iata("XXX")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertIsNone(result["airport"])

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            transport.ourairports_search("   ")

    def test_iata_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.ourairports_by_iata("GR")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.ourairports_search("Guarulhos", limit=0)


class TestOurAirportsHttpError(_TransportTestCase):
    routes = {"https://ourairports.com/data/airports.csv": (500, None, {})}

    def test_500_nao_levanta(self):
        result = transport.ourairports_search("Guarulhos")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- OpenFlights ------------------------------------------------------------

class TestOpenFlights(_TransportTestCase):
    routes = {
        "https://openflights.org/data/airports.dat": (200, OPENFLIGHTS_AIRPORTS, {}),
        "https://openflights.org/data/airlines.dat": (200, OPENFLIGHTS_AIRLINES, {}),
        "https://openflights.org/data/routes.dat": (200, OPENFLIGHTS_ROUTES, {}),
    }

    def test_airports_search_sucesso(self):
        result = transport.openflights_airports_search("Guarulhos")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openflights")
        self.assertEqual(len(result["airports"]), 1)
        airport = result["airports"][0]
        self.assertEqual(airport["iata"], "GRU")
        self.assertEqual(airport["icao"], "SBGR")
        self.assertEqual(airport["country"], "Brazil")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("openflights.org", kwargs["allowed_hosts"])

    def test_airports_search_por_pais(self):
        result = transport.openflights_airports_search("brazil")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["airports"]), 2)

    def test_airlines_search_sucesso(self):
        result = transport.openflights_airlines_search("LATAM")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["airlines"]), 1)
        airline = result["airlines"][0]
        self.assertEqual(airline["iata"], "LA")
        self.assertEqual(airline["callsign"], "LAN")
        self.assertEqual(airline["country"], "Brazil")

    def test_airlines_search_por_callsign(self):
        result = transport.openflights_airlines_search("gol")
        self.assertTrue(result["ok"])
        self.assertEqual(result["airlines"][0]["iata"], "G3")

    def test_routes_sucesso(self):
        result = transport.openflights_routes("GRU")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["routes"]), 2)
        self.assertEqual(result["routes"][0]["dest_iata"], "CGH")

    def test_routes_com_destino(self):
        result = transport.openflights_routes("GRU", dest_iata="CGH")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["routes"]), 1)
        self.assertEqual(result["routes"][0]["airline_iata"], "LA")

    def test_routes_sem_resultado(self):
        result = transport.openflights_routes("CGH")
        self.assertTrue(result["ok"])
        self.assertEqual(result["routes"], [])

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            transport.openflights_airports_search("")

    def test_iata_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.openflights_routes("GR")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            transport.openflights_airlines_search("LATAM", limit=101)


class TestOpenFlightsHttpError(_TransportTestCase):
    routes = {"https://openflights.org/data/airports.dat": (404, None, {})}

    def test_404_nao_levanta(self):
        result = transport.openflights_airports_search("Guarulhos")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 404)


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in transport.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(transport.__all__))
        self.assertEqual(len(transport.SOURCES), 10)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in transport.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(transport, name)), name)

    def test_fontes_com_e_sem_chave_marcadas(self):
        for key in ("aviationstack", "airlabs", "aerodatabox",
                    "transitland", "mobilitydata"):
            self.assertTrue(transport.SOURCES[key]["needs_key"], key)
        for key in ("adsblol", "gbfs", "openseamap", "ourairports", "openflights"):
            self.assertFalse(transport.SOURCES[key]["needs_key"], key)

    def test_nothing_not_linked(self):
        self.assertEqual(transport.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
