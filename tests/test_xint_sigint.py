"""Testes de xint_sigint: ADS-B, ACARS, AIS, satélites e clima espacial."""

import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_sigint as sigint
from garbage_intel.net import FetchResult


def _response(body: dict | list, status: int = 200) -> FetchResult:
    return FetchResult(
        url="https://example.invalid/x",
        final_url="https://example.invalid/x",
        status=status,
        headers={},
        body=json.dumps(body).encode("utf-8"),
        sha256="",
        address=None,
        elapsed_ms=1,
        redirects=0,
    )


def _text_response(body: str, status: int = 200) -> FetchResult:
    return FetchResult(
        url="https://example.invalid/x",
        final_url="https://example.invalid/x",
        status=status,
        headers={},
        body=body.encode("utf-8"),
        sha256="",
        address=None,
        elapsed_ms=1,
        redirects=0,
    )


def _fake_fetcher_factory(routes: dict[str, FetchResult]):
    def fake(url, **kwargs):
        for needle, response in routes.items():
            if needle in url:
                return response
        return _response({}, status=404)

    return fake


_ADSB_AC = {
    "ac": [
        {
            "hex": "e4006b",
            "flight": "GLO1234",
            "lat": -22.9,
            "lon": -43.2,
            "alt_baro": 35000,
            "gs": 450.0,
            "track": 90.0,
            "squawk": "7700",
            "mil": False,
            "r": "PR-GLO",
            "t": "B738",
        },
        {
            "hex": "abc123",
            "flight": "RCH123",
            "lat": -23.0,
            "lon": -43.0,
            "alt_baro": 30000,
            "gs": 400.0,
            "track": 180.0,
            "squawk": "1200",
            "mil": True,
            "r": "N12345",
            "t": "C17",
        },
    ],
    "total": 2,
}


class TestAdsbOne(unittest.TestCase):
    def test_aircraft_near(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsbone_aircraft_near(-22.9, -43.2, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["aircraft"][0]["hex"], "e4006b")

    def test_aircraft_near_invalid_lat(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_adsbone_aircraft_near(200.0, -43.2)

    def test_aircraft_by_hex_found(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsbone_aircraft_by_hex("e4006b", fetcher=fetcher)
        self.assertTrue(result["found"])
        self.assertEqual(result["aircraft"]["callsign"], "GLO1234")

    def test_aircraft_by_hex_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_adsbone_aircraft_by_hex("ZZZZ")

    def test_aircraft_by_callsign(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsbone_aircraft_by_callsign("GLO1234", fetcher=fetcher)
        self.assertTrue(result["found"])

    def test_military_aircraft(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsbone_military_aircraft(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_squawk_emergency(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsbone_squawk_emergency(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 6)

    def test_cross_source_compare(self):
        fetcher = _fake_fetcher_factory(
            {
                "api.adsb.one": _response(_ADSB_AC),
                "api.adsb.fi": _response(_ADSB_AC),
                "api.adsb.lol": _response({"ac": [], "total": 0}),
            }
        )
        result = sigint.sigint_adsb_cross_source_compare("e4006b", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["sources_with_data"], ["adsb.one", "adsb.fi"])
        self.assertEqual(result["divergences"], [])

    def test_cross_source_compare_divergence(self):
        other = {
            "ac": [
                {
                    "hex": "e4006b",
                    "flight": "GLO1234",
                    "lat": -22.0,
                    "lon": -43.2,
                    "alt_baro": 36000,
                    "gs": 450.0,
                    "track": 90.0,
                    "squawk": "7700",
                }
            ],
            "total": 1,
        }
        fetcher = _fake_fetcher_factory(
            {
                "api.adsb.one": _response(_ADSB_AC),
                "api.adsb.fi": _response(other),
                "api.adsb.lol": _response({"ac": [], "total": 0}),
            }
        )
        result = sigint.sigint_adsb_cross_source_compare("e4006b", fetcher=fetcher)
        self.assertTrue(result["divergences"])

    def test_cross_source_compare_error(self):
        fetcher = _fake_fetcher_factory({"api.adsb.one": _response(_ADSB_AC)})
        result = sigint.sigint_adsb_cross_source_compare("e4006b", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertIn("adsb.fi", result["errors"])


class TestAdsbOffline(unittest.TestCase):
    def test_track_parse(self):
        result = sigint.sigint_adsb_track_parse(_ADSB_AC)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_track_parse_json_text(self):
        result = sigint.sigint_adsb_track_parse(json.dumps(_ADSB_AC))
        self.assertEqual(result["count"], 2)

    def test_track_parse_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_adsb_track_parse({"now": 1})

    def test_squawk_decode_emergency(self):
        result = sigint.sigint_adsb_squawk_decode("7700")
        self.assertTrue(result["emergency"])
        self.assertEqual(result["meaning"], "Emergência geral")

    def test_squawk_decode_vfr(self):
        result = sigint.sigint_adsb_squawk_decode("1200")
        self.assertFalse(result["emergency"])
        self.assertIn("VFR", result["meaning"])

    def test_squawk_decode_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_adsb_squawk_decode("8888")

    def test_callsign_parse(self):
        result = sigint.sigint_adsb_callsign_parse("GLO1234")
        self.assertEqual(result["airline_prefix"], "GLO")
        self.assertEqual(result["flight_number"], "1234")

    def test_callsign_parse_generic(self):
        result = sigint.sigint_adsb_callsign_parse("N12345")
        self.assertIsNone(result["airline_prefix"])

    def test_emergency_scan(self):
        result = sigint.sigint_adsb_emergency_scan(_ADSB_AC["ac"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["emergencies"][0]["emergency_severity"], "alta")

    def test_altitude_profile(self):
        track = [
            {"altitude_ft": 30000},
            {"altitude_ft": 32000},
            {"altitude_ft": 32000},
            {"altitude_ft": 31000},
        ]
        result = sigint.sigint_adsb_altitude_profile(track)
        self.assertEqual(result["max_ft"], 32000)
        self.assertEqual(result["climbing"], 1)
        self.assertEqual(result["descending"], 1)
        self.assertEqual(result["level"], 1)

    def test_altitude_profile_short(self):
        result = sigint.sigint_adsb_altitude_profile([{"altitude_ft": 30000}])
        self.assertIsNone(result["max_ft"])

    def test_speed_heading_summary(self):
        track = [
            {"ground_speed_kt": 400, "track_deg": 90},
            {"ground_speed_kt": 420, "track_deg": 90},
        ]
        result = sigint.sigint_adsb_speed_heading_summary(track)
        self.assertEqual(result["mean_speed_kt"], 410.0)
        self.assertEqual(result["mean_heading_deg"], 90.0)

    def test_nearest_aircraft(self):
        result = sigint.sigint_adsb_nearest_aircraft(-22.9, -43.2, _ADSB_AC["ac"])
        self.assertTrue(result["found"])
        self.assertEqual(result["aircraft"]["hex"], "e4006b")
        self.assertAlmostEqual(result["distance_km"], 0.0, places=1)

    def test_nearest_aircraft_none(self):
        result = sigint.sigint_adsb_nearest_aircraft(-22.9, -43.2, [])
        self.assertFalse(result["found"])

    def test_hex_country_decode_brazil(self):
        result = sigint.sigint_adsb_hex_country_decode("c40000")
        self.assertTrue(result["found"])
        self.assertEqual(result["country"], "Brasil")

    def test_hex_country_decode_unknown(self):
        result = sigint.sigint_adsb_hex_country_decode("018000")
        self.assertFalse(result["found"])

    def test_military_flag_signals(self):
        result = sigint.sigint_adsb_military_flag_signals(
            {"hex": "abc123", "flight": "RCH123", "mil": True, "t": "C17"}
        )
        self.assertTrue(result["likely_military"])
        self.assertIn("flag mil (militar)", result["signals"])

    def test_aircraft_type_decode(self):
        result = sigint.sigint_adsb_aircraft_type_decode("E75L")
        self.assertTrue(result["found"])
        self.assertEqual(result["category"], "jato regional")

    def test_aircraft_type_decode_unknown(self):
        result = sigint.sigint_adsb_aircraft_type_decode("ZZZZ")
        self.assertFalse(result["found"])


_AIRFRAMES_MSGS = {
    "messages": [
        {
            "id": 1,
            "timestamp": "2026-12-07T00:00:00Z",
            "icao": "e4006b",
            "tail": "PR-GLO",
            "flight": "GLO1234",
            "label": "0A",
            "text": "POS N2254 W04312",
            "freq": 131.55,
        },
        {
            "id": 2,
            "timestamp": "2026-12-07T00:01:00Z",
            "icao": "e4006b",
            "tail": "PR-GLO",
            "flight": "GLO1234",
            "label": "H1",
            "text": "FUEL 12345 KG",
            "freq": 131.55,
        },
    ]
}


class TestAcars(unittest.TestCase):
    def test_message_search(self):
        fetcher = _fake_fetcher_factory({"airframes.io": _response(_AIRFRAMES_MSGS)})
        result = sigint.sigint_acars_message_search(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["messages"][0]["label"], "0A")

    def test_message_by_flight(self):
        fetcher = _fake_fetcher_factory({"airframes.io": _response(_AIRFRAMES_MSGS)})
        result = sigint.sigint_acars_message_by_flight("GLO1234", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["flight"], "GLO1234")

    def test_label_decode(self):
        result = sigint.sigint_acars_label_decode("0A")
        self.assertTrue(result["known"])
        self.assertIn("posição", result["meaning"])

    def test_label_decode_unknown(self):
        result = sigint.sigint_acars_label_decode("ZZ")
        self.assertFalse(result["known"])

    def test_label_decode_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_acars_label_decode("ABC")

    def test_position_extract_dms(self):
        result = sigint.sigint_acars_position_extract("POS N2254 W04312")
        self.assertTrue(result["found"])
        self.assertAlmostEqual(result["latitude"], 22.9, places=1)
        self.assertAlmostEqual(result["longitude"], -43.2, places=1)

    def test_position_extract_decimal(self):
        result = sigint.sigint_acars_position_extract("POS -22.9, -43.2")
        self.assertTrue(result["found"])
        self.assertEqual(result["latitude"], -22.9)

    def test_position_extract_none(self):
        result = sigint.sigint_acars_position_extract("FUEL 12345 KG")
        self.assertFalse(result["found"])

    def test_aircraft_lookup(self):
        fetcher = _fake_fetcher_factory(
            {"airframes.io": _response({"icao": "e4006b", "tail": "PR-GLO", "type": "B738"})}
        )
        result = sigint.sigint_acars_aircraft_lookup("e4006b", fetcher=fetcher)
        self.assertTrue(result["found"])
        self.assertEqual(result["aircraft"]["tail"], "PR-GLO")

    def test_message_classify(self):
        result = sigint.sigint_acars_message_classify("0A POS N2254 W04312")
        self.assertIn("posição", result["categories"])
        self.assertEqual(result["label"], "0A")

    def test_message_classify_fuel(self):
        result = sigint.sigint_acars_message_classify("FUEL 12345 KG")
        self.assertIn("combustível", result["categories"])

    def test_vdlm2_search(self):
        fetcher = _fake_fetcher_factory({"airframes.io": _response(_AIRFRAMES_MSGS)})
        result = sigint.sigint_vdlm2_message_search(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_hfdl_search(self):
        fetcher = _fake_fetcher_factory({"airframes.io": _response(_AIRFRAMES_MSGS)})
        result = sigint.sigint_hfdl_message_search(fetcher=fetcher)
        self.assertTrue(result["ok"])


_AIS_GEOJSON = {
    "type": "FeatureCollection",
    "features": [
        {
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [-43.2, -22.9]},
            "properties": {
                "mmsi": "710123456",
                "name": "NAVIO TESTE",
                "ship_type": 70,
                "speed": 12.5,
                "course": 90,
                "timestamp": "2026-12-07T00:00:00Z",
            },
        },
        {
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [-43.0, -22.8]},
            "properties": {
                "mmsi": "710654321",
                "name": "NAVIO DOIS",
                "ship_type": 60,
                "speed": 8.0,
                "course": 45,
                "timestamp": "2026-12-07T00:00:00Z",
            },
        },
    ],
}


class TestAis(unittest.TestCase):
    def test_openwaters_vessels_in_area(self):
        fetcher = _fake_fetcher_factory({"ais.openwaters.io": _response(_AIS_GEOJSON)})
        result = sigint.sigint_ais_openwaters_vessels_in_area(
            (-23.0, -43.5, -22.0, -42.5), fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["vessels"][0]["mmsi"], "710123456")

    def test_openwaters_vessel_track(self):
        track = {
            "track": [
                {"timestamp": "2026-12-07T00:00:00Z", "lat": -22.9, "lon": -43.2, "speed": 12.5},
                {"timestamp": "2026-12-07T01:00:00Z", "lat": -22.8, "lon": -43.1, "speed": 12.0},
            ]
        }
        fetcher = _fake_fetcher_factory({"ais.openwaters.io": _response(track)})
        result = sigint.sigint_ais_openwaters_vessel_track("710123456", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_friends_vessels_in_area_json(self):
        fetcher = _fake_fetcher_factory(
            {"aisfriends.com": _response({"vessels": [{"mmsi": "710123456", "name": "NAVIO TESTE", "lat": -22.9, "lon": -43.2}]})}
        )
        result = sigint.sigint_ais_friends_vessels_in_area(-22.9, -43.2, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_friends_vessels_in_area_html(self):
        html = "<table><tr><td>710123456</td><td>NAVIO TESTE</td><td>Carga</td></tr></table>"
        fetcher = _fake_fetcher_factory({"aisfriends.com": _text_response(html)})
        result = sigint.sigint_ais_friends_vessels_in_area(-22.9, -43.2, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_kystverket_vessels_in_area(self):
        fetcher = _fake_fetcher_factory(
            {"kystverket.no": _response(_AIS_GEOJSON)}
        )
        result = sigint.sigint_ais_kystverket_vessels_in_area(
            (-23.0, -43.5, -22.0, -42.5), fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_mmsi_validate(self):
        result = sigint.sigint_ais_mmsi_validate("710123456")
        self.assertTrue(result["valid"])
        self.assertEqual(result["mid"], "710")

    def test_mmsi_validate_invalid(self):
        result = sigint.sigint_ais_mmsi_validate("123")
        self.assertFalse(result["valid"])

    def test_mmsi_country_decode(self):
        result = sigint.sigint_ais_mmsi_country_decode("710123456")
        self.assertTrue(result["found"])

    def test_imo_validate(self):
        result = sigint.sigint_ais_imo_validate("9074729")
        self.assertTrue(result["valid"])

    def test_imo_validate_invalid(self):
        result = sigint.sigint_ais_imo_validate("9074728")
        self.assertFalse(result["valid"])

    def test_vessel_type_decode(self):
        result = sigint.sigint_ais_vessel_type_decode(70)
        self.assertTrue(result["found"])
        self.assertEqual(result["meaning"], "Carga")

    def test_vessel_type_decode_passenger(self):
        result = sigint.sigint_ais_vessel_type_decode(60)
        self.assertEqual(result["meaning"], "Passageiros")

    def test_cruise_vessel_search(self):
        html = '<a href="/ships/queen-mary-2/">Queen Mary 2</a>'
        fetcher = _fake_fetcher_factory({"cruisemapper.com": _text_response(html)})
        result = sigint.sigint_ais_cruise_vessel_search("Queen", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["vessels"][0]["name"], "Queen Mary 2")

    def test_tradlinx_vessel_lookup(self):
        html = '<a href="/vessel/123">NAVIO TESTE</a> MMSI 710123456 IMO 9074729'
        fetcher = _fake_fetcher_factory({"tradlinx.com": _text_response(html)})
        result = sigint.sigint_ais_tradlinx_vessel_lookup("NAVIO TESTE", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["mmsi"], "710123456")
        self.assertEqual(result["imo"], "9074729")

    def test_track_parse(self):
        result = sigint.sigint_ais_track_parse(_AIS_GEOJSON)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertGreater(result["total_distance_km"], 0)

    def test_dark_vessel_signals(self):
        vessels = [
            {"mmsi": "710123456", "name": "NAVIO TESTE", "latitude": -22.9, "longitude": -43.2, "timestamp": "2020-01-01T00:00:00Z"},
            {"mmsi": "", "name": "FANTASMA"},
            {"mmsi": "710654321", "name": "NAVIO DOIS", "latitude": -22.8, "longitude": -43.1, "timestamp": datetime.now(timezone.utc).isoformat()},
        ]
        result = sigint.sigint_ais_dark_vessel_signals(vessels)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["scanned"], 3)


_SATNOGS_SATS = {
    "results": [
        {
            "norad_cat_id": 25544,
            "name": "ISS",
            "status": "alive",
            "decayed": None,
            "launched": "1998-11-20",
            "countries": "USA",
        }
    ]
}

_TLE_ISS = (
    "1 25544U 98067A   24001.50000000  .00016717  00000-0  30645-3 0  9000\n"
    "2 25544  51.6416 208.9163 0006703  69.9862  25.2906 15.49560532449999"
)

_UCS_CSV = (
    "Name of Satellite, Alternate Names,Country/Org of UN Registry,Operator/Owner,"
    "Users,Purpose,Detailed Purpose,Class of Orbit,Type of Orbit,"
    "Longitude of GEO (degrees),Perigee (km),Apogee (km),Eccentricity,"
    "Inclination (degrees),Period (minutes),Launch Mass (kg.),Dry Mass (kg.),"
    "Power (watts),Date of Launch,Expected Lifetime,NORAD Number,COSPAR Number,"
    "Launch Site,Launch Vehicle\n"
    "ISS,ISS,USA,NASA,Civil,Communications,ISS,LEO,Sun-Synchronous,,408,420,0.0006,51.6,92.9,420000,420000,84000,1998-11-20,15 years,25544,1998-067A,Kennedy,Proton\n"
    "GPS IIF-12,GPS,USA,USAF,Military,Navigation,Navigation,MEO,Non-Polar Inclined,,20180,20180,0.0,55.0,717.9,1630,900,2000,2015-03-25,12 years,40534,2015-013A,Cape Canaveral,Atlas V\n"
)


class TestSatellites(unittest.TestCase):
    def test_satnogs_satellite_search(self):
        fetcher = _fake_fetcher_factory({"db.satnogs.org": _response(_SATNOGS_SATS)})
        result = sigint.sigint_satnogs_satellite_search("ISS", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["satellites"][0]["norad_id"], 25544)

    def test_satnogs_transmitters_by_norad(self):
        body = {
            "results": [
                {
                    "uuid": "abc-123",
                    "description": "Voz FM",
                    "downlink_low": 145800000,
                    "downlink_high": 145800000,
                    "mode": "FM",
                    "status": "active",
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"db.satnogs.org": _response(body)})
        result = sigint.sigint_satnogs_transmitters_by_norad(25544, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["transmitters"][0]["downlink_low_hz"], 145800000)

    def test_satnogs_transmitters_all(self):
        body = {"results": [{"uuid": "x", "description": "Beacon", "downlink_low": 437000000, "mode": "CW", "status": "active"}]}
        fetcher = _fake_fetcher_factory({"db.satnogs.org": _response(body)})
        result = sigint.sigint_satnogs_transmitters(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_satnogs_tle_by_norad(self):
        body = {
            "results": [
                {
                    "tle0": "ISS (ZARYA)",
                    "tle1": _TLE_ISS.splitlines()[0],
                    "tle2": _TLE_ISS.splitlines()[1],
                    "updated": "2024-01-01T00:00:00Z",
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"db.satnogs.org": _response(body)})
        result = sigint.sigint_satnogs_tle_by_norad(25544, fetcher=fetcher)
        self.assertTrue(result["found"])
        self.assertIn("25544", result["tle1"])

    def test_satnogs_observations_by_satellite(self):
        body = {
            "results": [
                {
                    "id": 123,
                    "start": "2024-01-01T00:00:00Z",
                    "end": "2024-01-01T00:10:00Z",
                    "ground_station": 42,
                    "vetted_status": "good",
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"network.satnogs.org": _response(body)})
        result = sigint.sigint_satnogs_observations_by_satellite(25544, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_satnogs_stations_near(self):
        body = {
            "results": [
                {"id": 1, "name": "Station 1", "lat": -22.9, "lon": -43.2, "status": "Online", "qth": "GG87"},
                {"id": 2, "name": "Station 2", "lat": 40.0, "lon": -74.0, "status": "Online", "qth": "FN20"},
            ]
        }
        fetcher = _fake_fetcher_factory({"network.satnogs.org": _response(body)})
        result = sigint.sigint_satnogs_stations_near(-22.9, -43.2, 100.0, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["name"], "Station 1")

    def test_ucs_satellite_search(self):
        result = sigint.sigint_ucs_satellite_search(_UCS_CSV, "ISS")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["satellites"][0]["norad_id"], 25544)

    def test_ucs_satellite_by_norad(self):
        result = sigint.sigint_ucs_satellite_by_norad(_UCS_CSV, 40534)
        self.assertTrue(result["found"])
        self.assertEqual(result["satellite"]["name"], "GPS IIF-12")

    def test_ucs_satellite_by_norad_not_found(self):
        result = sigint.sigint_ucs_satellite_by_norad(_UCS_CSV, 99999)
        self.assertFalse(result["found"])

    def test_ucs_purpose_stats(self):
        result = sigint.sigint_ucs_satellite_purpose_stats(_UCS_CSV)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["purposes"]["Communications"], 1)
        self.assertEqual(result["purposes"]["Navigation"], 1)

    def test_iss_position_now(self):
        body = {
            "latitude": -22.9,
            "longitude": -43.2,
            "altitude": 420.0,
            "velocity": 27600.0,
            "visibility": "daylight",
            "timestamp": 1704067200,
        }
        fetcher = _fake_fetcher_factory({"api.wheretheiss.at": _response(body)})
        result = sigint.sigint_iss_position_now(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["latitude"], -22.9)
        self.assertEqual(result["altitude_km"], 420.0)

    def test_iss_crew_now(self):
        body = {
            "number": 7,
            "people": [
                {"name": "Astronauta Um", "craft": "ISS"},
                {"name": "Astronauta Dois", "craft": "ISS"},
                {"name": "Taikonauta", "craft": "Tiangong"},
            ],
        }
        fetcher = _fake_fetcher_factory({"api.open-notify.org": _response(body)})
        result = sigint.sigint_iss_crew_now(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["iss_crew_count"], 2)
        self.assertEqual(result["people_in_space"], 7)

    def test_tle_parse(self):
        result = sigint.sigint_tle_parse(_TLE_ISS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["norad_id"], 25544)
        self.assertAlmostEqual(result["inclination_deg"], 51.6416, places=3)
        self.assertAlmostEqual(result["mean_motion_rev_per_day"], 15.4956, places=3)

    def test_tle_parse_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_tle_parse("linha só")

    def test_tle_orbit_summary(self):
        result = sigint.sigint_tle_orbit_summary(_TLE_ISS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["orbit_type"], "LEO (órbita baixa)")
        self.assertAlmostEqual(result["period_min"], 92.9, places=1)

    def test_tle_checksum_validate(self):
        result = sigint.sigint_tle_checksum_validate(_TLE_ISS)
        self.assertIn("line1_valid", result)
        self.assertIn("line2_valid", result)

    def test_tle_epoch_age(self):
        result = sigint.sigint_tle_epoch_age(_TLE_ISS)
        self.assertTrue(result["ok"])
        self.assertGreater(result["age_days"], 0)
        self.assertTrue(result["stale"])

    def test_heavens_above_url(self):
        result = sigint.sigint_satellite_heavens_above_url(25544, -22.9, -43.2)
        self.assertTrue(result["ok"])
        self.assertIn("satid=25544", result["url"])

    def test_amsat_status_list(self):
        html = "<table><tr><th>Sat</th><th>Status</th></tr><tr><td>ISS</td><td>Operacional</td><td>PY1ABC</td><td>2024-01-01</td></tr></table>"
        fetcher = _fake_fetcher_factory({"amsat.org": _text_response(html)})
        result = sigint.sigint_amsat_status_list(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["entries"][0]["satellite"], "ISS")

    def test_ariss_iss_frequencies(self):
        result = sigint.sigint_ariss_iss_frequencies()
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["count"], 5)
        freqs = [f["frequency_mhz"] for f in result["frequencies"]]
        self.assertIn(145.8, freqs)
        self.assertIn(145.825, freqs)

    def test_jpl_horizons_ephemeris(self):
        body = {
            "signature": {"source": "NASA/JPL Horizons", "version": "4.1"},
            "result": "Ephemeris for Mars",
        }
        fetcher = _fake_fetcher_factory({"ssd-api.jpl.nasa.gov": _response(body)})
        result = sigint.sigint_jpl_horizons_ephemeris("499", "2026-12-01", "2026-12-02", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["ephemeris"], "Ephemeris for Mars")

    def test_hfcc_schedule(self):
        html = '<a href="a26.txt">A26</a> <a href="b25.txt">B25</a>'
        fetcher = _fake_fetcher_factory({"hfcc.org": _text_response(html)})
        result = sigint.sigint_hfcc_schedule(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["file"], "b25.txt")

    def test_hfcc_schedule_season(self):
        html = '<a href="a26.txt">A26</a> <a href="b25.txt">B25</a>'
        fetcher = _fake_fetcher_factory({"hfcc.org": _text_response(html)})
        result = sigint.sigint_hfcc_schedule("a26", fetcher=fetcher)
        self.assertEqual(result["file"], "a26.txt")

    def test_hfcc_schedule_season_missing(self):
        html = '<a href="a26.txt">A26</a>'
        fetcher = _fake_fetcher_factory({"hfcc.org": _text_response(html)})
        result = sigint.sigint_hfcc_schedule("z99", fetcher=fetcher)
        self.assertFalse(result["found"])


class TestSwpc(unittest.TestCase):
    def test_kp_index_now(self):
        body = [{"time_tag": "2026-12-07T00:00:00Z", "kp_index": 3.0, "estimated_kp": 3.0}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_kp_index_now(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["kp_index"], 3.0)

    def test_kp_forecast(self):
        body = [{"date": "2026-12-07", "kp_index": 3.0, "a_index": 12, "solar_flux": 120.0}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_kp_forecast(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_solar_wind_now(self):
        body = [{"time_tag": "2026-12-07T00:00:00Z", "density": 5.0, "speed": 400.0, "temperature": 100000.0, "bt": 5.0, "bz_gsm": -2.0}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_solar_wind_now(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["speed_km_s"], 400.0)

    def test_noaa_scales(self):
        body = {
            "DateStamp": "2026-12-07",
            "R": {"Scale": "R1", "Text": "Minor", "MinorProb": 20, "MajorProb": 5},
            "S": {"Scale": "S1", "Text": "Minor", "MinorProb": 10, "MajorProb": 1},
            "G": {"Scale": "G1", "Text": "Minor", "MinorProb": 15, "MajorProb": 2},
        }
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_noaa_scales(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["scales"]["G"]["scale"], "G1")

    def test_alerts(self):
        body = [{"messageID": "1", "issue_datetime": "2026-12-07T00:00:00Z", "messageType": "ALERT", "message": "Geomagnetic storm"}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_alerts(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_aurora_probability_at(self):
        body = {
            "Observation Time": "2026-12-07T00:00:00Z",
            "Forecast Time": "2026-12-07T00:30:00Z",
            "coordinates": [[-65.0, -45.0, 80], [60.0, 10.0, 20]],
        }
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_aurora_probability_at(-65.0, -45.0, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["probability_percent"], 80)

    def test_goes_xray_flux(self):
        body = [{"time_tag": "2026-12-07T00:00:00Z", "flux": 1.5e-6, "satellite": "GOES-16", "energy": "0.1-0.8 nm"}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_goes_xray_flux(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["flare_class"], "C")

    def test_dst_index(self):
        body = [{"time_tag": "2026-12-07T00:00:00Z", "dst": -120}]
        fetcher = _fake_fetcher_factory({"services.swpc.noaa.gov": _response(body)})
        result = sigint.sigint_swpc_dst_index(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["storm_level"], "tempestade intensa")

    def test_hf_propagation_assessment_given(self):
        result = sigint.sigint_hf_propagation_assessment(kp_index=2.0, solar_flux=120.0)
        self.assertTrue(result["ok"])
        self.assertIn("boas", result["conditions"])

    def test_hf_propagation_assessment_fetch(self):
        fetcher = _fake_fetcher_factory(
            {"services.swpc.noaa.gov": _response([{"time_tag": "2026-12-07T00:00:00Z", "kp_index": 7.0}])}
        )
        result = sigint.sigint_hf_propagation_assessment(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertIn("ruins", result["conditions"])


_AWC_METAR = {
    "features": [
        {
            "properties": {
                "rawOb": "SBGR 070000Z 23008KT 9999 FEW015 SCT030 24/18 Q1012",
                "obsTime": "2026-12-07T00:00:00Z",
                "temp": 24,
                "dewp": 18,
                "wdir": 230,
                "wspd": 8,
                "visib": 10,
                "altim": 29.88,
                "fltCat": "VFR",
            }
        }
    ]
}

_AWC_TAF = {
    "features": [
        {
            "properties": {
                "rawTAF": "TAF SBGR 070000Z 0700/0800 23008KT 9999 FEW015",
                "issueTime": "2026-12-07T00:00:00Z",
                "validTimeFrom": "2026-12-07T00:00:00Z",
                "validTimeTo": "2026-12-08T00:00:00Z",
            }
        }
    ]
}


class TestWeather(unittest.TestCase):
    def test_metar_fetch(self):
        fetcher = _fake_fetcher_factory({"aviationweather.gov": _response(_AWC_METAR)})
        result = sigint.sigint_metar_fetch("SBGR", fetcher=fetcher)
        self.assertTrue(result["found"])
        self.assertEqual(result["temperature_c"], 24)
        self.assertEqual(result["flight_category"], "VFR")

    def test_metar_fetch_not_found(self):
        fetcher = _fake_fetcher_factory({"aviationweather.gov": _response({"features": []})})
        result = sigint.sigint_metar_fetch("SBGR", fetcher=fetcher)
        self.assertFalse(result["found"])

    def test_taf_fetch(self):
        fetcher = _fake_fetcher_factory({"aviationweather.gov": _response(_AWC_TAF)})
        result = sigint.sigint_taf_fetch("SBGR", fetcher=fetcher)
        self.assertTrue(result["found"])
        self.assertIn("TAF SBGR", result["raw_text"])

    def test_sigmet_fetch(self):
        body = {
            "features": [
                {
                    "properties": {
                        "rawAirSigmet": "WSBZ01 SBGR 070000",
                        "hazard": "TS",
                        "severity": "SEV",
                        "validTimeFrom": "2026-12-07T00:00:00Z",
                        "validTimeTo": "2026-12-07T06:00:00Z",
                    }
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"aviationweather.gov": _response(body)})
        result = sigint.sigint_sigmet_fetch(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["sigmets"][0]["hazard"], "TS")

    def test_pirep_fetch(self):
        body = {
            "features": [
                {
                    "properties": {
                        "rawOb": "UA /OV SBGR /TM 0000 /FL350 /TP B738 /TB LGT",
                        "obsTime": "2026-12-07T00:00:00Z",
                        "acType": "B738",
                        "lat": -23.4,
                        "lon": -46.4,
                        "fltLvl": 350,
                        "tbInt": "LGT",
                    }
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"aviationweather.gov": _response(body)})
        result = sigint.sigint_pirep_fetch(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_ogimet_metar_history(self):
        page = "SBGR 070000Z 23008KT 9999 FEW015 24/18 Q1012\nSBGR 070100Z 23008KT 9999 FEW015 24/18 Q1012"
        fetcher = _fake_fetcher_factory({"ogimet.com": _text_response(page)})
        result = sigint.sigint_ogimet_metar_history("SBGR", "2026-12-07", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_rainviewer_radar_url(self):
        body = {"radar": {"past": [{"time": 1704067200, "path": "/v2/radar/1704067200"}]}}
        fetcher = _fake_fetcher_factory({"api.rainviewer.com": _response(body)})
        result = sigint.sigint_rainviewer_radar_url(-22.9, -43.2, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertIn("1704067200", result["tile_url_template"])

    def test_notam_parse(self):
        text = "A1234/26 NOTAMN Q) SBGR A) SBGR B) 2612070000 C) 2612080000 E) RWY 09L/27R CLSD"
        result = sigint.sigint_notam_parse(text)
        self.assertTrue(result["ok"])
        self.assertEqual(result["notam_id"], "A1234/26")
        self.assertEqual(result["airport"], "SBGR")
        self.assertIn("RWY", result["text"])

    def test_metar_decode(self):
        result = sigint.sigint_metar_decode(
            "SBGR 070000Z 23008KT 9999 FEW015 SCT030 24/18 Q1012"
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["station"], "SBGR")
        self.assertEqual(result["wind_direction_deg"], 230)
        self.assertEqual(result["wind_speed_kt"], 8)
        self.assertEqual(result["temperature_c"], 24)
        self.assertEqual(result["dewpoint_c"], 18)
        self.assertEqual(result["qnh_hpa"], 1012)
        self.assertEqual(len(result["clouds"]), 2)

    def test_metar_decode_gust(self):
        result = sigint.sigint_metar_decode("SBGR 070000Z 23015G25KT 9999 24/18 Q1012")
        self.assertEqual(result["wind_gust_kt"], 25)

    def test_metar_decode_invalid(self):
        with self.assertRaises(ValidationError):
            sigint.sigint_metar_decode("SBGR")

    def test_taf_decode(self):
        result = sigint.sigint_taf_decode(
            "TAF SBGR 070000Z 0700/0800 23008KT 9999 FEW015 TEMPO 0710/0714 23012KT"
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["station"], "SBGR")
        self.assertEqual(result["valid_from"], "0700")
        self.assertEqual(result["valid_to"], "0800")
        self.assertEqual(len(result["changes"]), 1)
        self.assertEqual(result["changes"][0]["type"], "TEMPO")


_FAA_APT_CSV = (
    "ARPT_ID,ARPT_NAME,CITY,STATE,COUNTRY,LAT_DEC,LONG_DEC,ELEV,ARPT_TYPE\n"
    "SBGR,AEROPORTO INTERNACIONAL DE SAO PAULO/GUARULHOS,SAO PAULO,SP,BR,-23.4356,-46.4731,2459,INTERNATIONAL\n"
    "SBRJ,AEROPORTO SANTOS DUMONT,RIO DE JANEIRO,RJ,BR,-22.9100,-43.1631,11,DOMESTIC\n"
)

_FAA_FREQ_CSV = (
    "ARPT_ID,FREQ,COMM_TYPE,COMM_USE,SECTOR\n"
    "SBGR,121.9,TOWER,TOWER,\n"
    "SBGR,118.1,APPROACH,APPROACH,\n"
    "SBRJ,118.7,TOWER,TOWER,\n"
)

_FAA_DOF_CSV = (
    "OAS_ID,LAT_DEC,LONG_DEC,HEIGHT_AGL,TYPE\n"
    "1,-23.4356,-46.4731,100,TOWER\n"
    "2,-23.0000,-46.0000,50,BUILDING\n"
)


class TestFaa(unittest.TestCase):
    def test_faa_airport_data(self):
        result = sigint.sigint_faa_airport_data(_FAA_APT_CSV, "SBGR")
        self.assertTrue(result["found"])
        self.assertEqual(result["airport"]["city"], "SAO PAULO")
        self.assertAlmostEqual(result["airport"]["latitude"], -23.4356, places=3)

    def test_faa_airport_data_not_found(self):
        result = sigint.sigint_faa_airport_data(_FAA_APT_CSV, "KJFK")
        self.assertFalse(result["found"])

    def test_faa_aircraft_registry_search(self):
        html = "<table><tr><td>N12345</td><td>Boeing</td><td>737-800</td><td>Airline</td></tr></table>"
        fetcher = _fake_fetcher_factory({"registry.faa.gov": _text_response(html)})
        result = sigint.sigint_faa_aircraft_registry_search("N12345", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["results"][0]["n_number"], "N12345")

    def test_faa_obstacle_near(self):
        result = sigint.sigint_faa_obstacle_near(_FAA_DOF_CSV, -23.4356, -46.4731, 10.0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["obstacles"][0]["type"], "TOWER")

    def test_faa_comm_frequency_search(self):
        result = sigint.sigint_faa_comm_frequency_search(_FAA_FREQ_CSV, "SBGR")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["frequencies"][0]["frequency_mhz"], 121.9)


class TestExtras(unittest.TestCase):
    def test_signal_table_all(self):
        result = sigint.sigint_signal_table()
        self.assertTrue(result["ok"])
        self.assertGreater(result["count"], 20)

    def test_signal_table_frequency(self):
        result = sigint.sigint_signal_table(1090.0)
        self.assertEqual(result["signals"][0]["name"], "ADS-B (1090ES)")

    def test_band_plan_all(self):
        result = sigint.sigint_band_plan()
        self.assertEqual(result["count"], 8)

    def test_band_plan_frequency(self):
        result = sigint.sigint_band_plan(145.8)
        self.assertTrue(result["ok"])
        self.assertEqual(result["band"], "VHF")

    def test_band_plan_outside(self):
        result = sigint.sigint_band_plan(1000000.0)
        self.assertFalse(result["found"])

    def test_sigidwiki_search_url(self):
        result = sigint.sigint_sigidwiki_search_url("ADS-B")
        self.assertTrue(result["ok"])
        self.assertIn("sigidwiki.com", result["url"])
        self.assertIn("ADS-B", result["url"])

    def test_fcc_uls_search(self):
        body = {
            "Licenses": [
                {
                    "callsign": "KABC123",
                    "licensee": "Test Corp",
                    "serviceDesc": "Aviation",
                    "statusDesc": "Active",
                    "grantDate": "2020-01-01",
                    "expiredDate": "2030-01-01",
                    "frequency": 121.5,
                }
            ]
        }
        fetcher = _fake_fetcher_factory({"data.fcc.gov": _response(body)})
        result = sigint.sigint_fcc_uls_search("KABC123", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["licenses"][0]["callsign"], "KABC123")

    def test_sources_registry(self):
        self.assertIn("adsb_one", sigint.SOURCES)
        self.assertIn("swpc", sigint.SOURCES)
        self.assertIn("satnogs_db", sigint.SOURCES)
        for entry in sigint.SOURCES.values():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_plan", entry)
            self.assertIn("functions", entry)
            self.assertFalse(entry["needs_key"])


if __name__ == "__main__":
    unittest.main()
