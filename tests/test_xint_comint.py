"""Testes COMINT — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: as funções recebem um fetcher falso que
devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_comint as comint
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


_CALLOOK_JSON = {
    "status": "VALID",
    "type": "PERSON",
    "name": "Teste da Silva",
    "class": "E",
    "grid": "GG66ab",
    "lat": "-22.9",
    "lon": "-43.2",
    "address": "Rua Teste, São Gonçalo",
    "grant": "2020-01-01",
    "expiry": "2030-01-01",
}

_HAMQTH_HTML = """
<html><h1>PU2XYZ</h1><table>
<tr><td>Nome</td><td>Teste da Silva</td></tr>
<tr><td>QTH</td><td>São Gonçalo</td></tr>
<tr><td>Grid</td><td>GG66ab</td></tr>
<tr><td>País</td><td>Brasil</td></tr>
</table></html>
"""

_RADIOID_JSON = {
    "count": 1,
    "results": [
        {"id": 7241234, "callsign": "PU2XYZ", "fname": "Teste",
         "surname": "Silva", "city": "São Gonçalo", "state": "RJ",
         "country": "Brazil"},
    ],
}

_BM_GROUPS = {"91": "World-wide", "724": "Brasil", "2": "Cluster"}

_REPEATERBOOK_JSON = {
    "results": [
        {"Callsign": "PU2XYZ", "Frequency": "146.520", "Input Freq": "146.520",
         "PL": "88.5", "Mode": "FM", "Nearest City": "São Gonçalo",
         "State": "RJ", "Country": "Brazil", "Latitude": "-22.9",
         "Longitude": "-43.2", "Operational Status": "On-air",
         "DMR": "0", "D-Star": "0", "System Fusion": "0"},
        {"Callsign": "PU2ABC", "Frequency": "439.000", "Input Freq": "434.000",
         "PL": "88.5", "Mode": "FM", "Nearest City": "Niterói",
         "State": "RJ", "Country": "Brazil", "Latitude": "-22.88",
         "Longitude": "-43.1", "Operational Status": "On-air",
         "DMR": "1", "D-Star": "0", "System Fusion": "0"},
    ]
}

_PSK_JSON = {
    "receptionReport": [
        {"senderCallsign": "PU2XYZ", "receiverCallsign": "K1ABC",
         "frequency": 14074000, "mode": "FT8", "sNR": -12,
         "flowStartSeconds": 1765000000, "senderLocator": "GG66ab",
         "receiverLocator": "FN42"},
        {"senderCallsign": "PU2XYZ", "receiverCallsign": "DL1XYZ",
         "frequency": 7074000, "mode": "FT8", "sNR": -8,
         "flowStartSeconds": 1765000100, "senderLocator": "GG66ab",
         "receiverLocator": "JO31"},
    ]
}

_WSPR_JSON = {
    "data": [
        {"time": "2026-12-07 00:00:00", "tx_sign": "PU2XYZ",
         "rx_sign": "K1ABC", "frequency": 14095600, "snr": -20,
         "drift": 0, "tx_lat": -22.9, "tx_lon": -43.2,
         "rx_lat": 42.0, "rx_lon": -71.0, "tx_loc": "GG66",
         "rx_loc": "FN42", "power": 23, "distance": 7800},
        {"time": "2026-12-07 00:10:00", "tx_sign": "PU2XYZ",
         "rx_sign": "DL1XYZ", "frequency": 14095600, "snr": -15,
         "drift": 1, "tx_lat": -22.9, "tx_lon": -43.2,
         "rx_lat": 51.0, "rx_lon": 10.0, "tx_loc": "GG66",
         "rx_loc": "JO31", "power": 23, "distance": 9800},
    ]
}

_DXWATCH_JSON = {
    "spots": [
        {"dx": "PU2XYZ", "spotter": "K1ABC", "freq": 14074.0,
         "band": "20m", "mode": "FT8", "time": "2026-12-07T00:00:00Z",
         "comment": "CQ"},
        {"dx": "DL1XYZ", "spotter": "W1ABC", "freq": 7074.0,
         "band": "40m", "mode": "FT8", "time": "2026-12-07T00:05:00Z",
         "comment": ""},
    ]
}

_SHORTWAVE_HTML = """
<table><tr><td>Rádio Teste</td><td>Português</td><td>Brasil</td>
<td>0000-0100</td><td>1234567</td></tr></table>
"""

_SDR_HTML = """
<html><body>
<a href="http://kiwi1.example.invalid:8073/">KiwiSDR Teste</a> São Gonçalo, Brasil
<a href="http://kiwi2.example.invalid:8073/">KiwiSDR Dois</a> Niterói, Brasil
</body></html>
"""


class TestAprsOffline(unittest.TestCase):
    def test_callsign_validate_ok(self):
        result = comint.comint_aprs_callsign_validate("PU2XYZ-7")
        self.assertTrue(result["valid"])
        self.assertEqual(result["base"], "PU2XYZ")
        self.assertEqual(result["ssid"], 7)

    def test_callsign_validate_bad(self):
        result = comint.comint_aprs_callsign_validate("12345")
        self.assertFalse(result["valid"])

    def test_maidenhead_encode(self):
        result = comint.comint_aprs_maidenhead_encode(-22.9, -43.2, precision=6)
        self.assertTrue(result["ok"])
        self.assertEqual(result["grid"], "GG87jc")

    def test_maidenhead_encode_4(self):
        result = comint.comint_aprs_maidenhead_encode(-22.9, -43.2, precision=4)
        self.assertEqual(result["grid"], "GG87")

    def test_maidenhead_decode(self):
        result = comint.comint_aprs_maidenhead_decode("GG87jc")
        self.assertTrue(result["ok"])
        self.assertAlmostEqual(result["latitude"], -22.8958, places=3)
        self.assertAlmostEqual(result["longitude"], -43.2083, places=3)

    def test_maidenhead_decode_invalid(self):
        with self.assertRaises(ValidationError):
            comint.comint_aprs_maidenhead_decode("ZZ99")

    def test_packet_parse_position(self):
        packet = "PU2XYZ>APRS,WIDE1-1:!2245.00S/04312.00W>Teste de posição"
        result = comint.comint_aprs_packet_parse(packet)
        self.assertTrue(result["valid"])
        self.assertAlmostEqual(result["latitude"], -22.75, places=2)
        self.assertAlmostEqual(result["longitude"], -43.2, places=2)
        self.assertEqual(result["symbol"], "/>")
        self.assertEqual(result["comment"], "Teste de posição")

    def test_packet_parse_message(self):
        packet = "PU2XYZ>APRS::PU2ABC   :Olá, teste"
        result = comint.comint_aprs_packet_parse(packet)
        self.assertTrue(result["valid"])
        self.assertEqual(result["addressee"], "PU2ABC")
        self.assertEqual(result["comment"], "Olá, teste")

    def test_packet_parse_invalid(self):
        result = comint.comint_aprs_packet_parse("sem seta nem dois pontos")
        self.assertFalse(result["valid"])

    def test_symbol_decode(self):
        result = comint.comint_aprs_symbol_decode("/>")
        self.assertTrue(result["valid"])
        self.assertEqual(result["description"], "Carro")

    def test_symbol_decode_bad(self):
        result = comint.comint_aprs_symbol_decode("X")
        self.assertFalse(result["valid"])


class TestCallbooks(unittest.TestCase):
    def test_callook_found(self):
        fetcher = _fake_fetcher_factory({"callook.info": _CALLOOK_JSON})
        result = comint.comint_callsign_lookup_callook("PU2XYZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "Teste da Silva")
        self.assertEqual(result["grid"], "GG66ab")

    def test_callook_not_found(self):
        fetcher = _fake_fetcher_factory(
            {"callook.info": _response({"status": "INVALID"}, status=404)}
        )
        result = comint.comint_callsign_lookup_callook("PU2ZZZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_callook_invalid_callsign(self):
        with self.assertRaises(ValidationError):
            comint.comint_callsign_lookup_callook("12345")

    def test_hamqth_found(self):
        fetcher = _fake_fetcher_factory({"hamqth.com": _HAMQTH_HTML})
        result = comint.comint_callsign_lookup_hamqth("PU2XYZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["qth"], "São Gonçalo")
        self.assertEqual(result["grid"], "GG66ab")

    def test_country_decode(self):
        result = comint.comint_callsign_country_decode("PU2XYZ")
        self.assertTrue(result["found"])
        self.assertEqual(result["country"], "Brasil")
        result2 = comint.comint_callsign_country_decode("K1ABC")
        self.assertEqual(result2["country"], "Estados Unidos")


class TestDmrBrandmeister(unittest.TestCase):
    def test_radioid_by_callsign(self):
        fetcher = _fake_fetcher_factory({"radioid.net": _RADIOID_JSON})
        result = comint.comint_dmr_id_lookup_radioid("PU2XYZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["entries"][0]["id"], 7241234)

    def test_radioid_by_id(self):
        fetcher = _fake_fetcher_factory({"radioid.net": _RADIOID_JSON})
        result = comint.comint_dmr_id_lookup_radioid("7241234", fetcher=fetcher)
        self.assertTrue(result["found"])

    def test_radioid_not_found(self):
        fetcher = _fake_fetcher_factory({"radioid.net": {"count": 0, "results": []}})
        result = comint.comint_dmr_id_lookup_radioid("PU2ZZZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_dmr_id_validate(self):
        result = comint.comint_dmr_id_validate("7241234")
        self.assertTrue(result["valid"])
        self.assertEqual(result["country"], "Brasil")
        result2 = comint.comint_dmr_id_validate("3101234")
        self.assertEqual(result2["country"], "Estados Unidos")

    def test_dmr_id_validate_bad(self):
        result = comint.comint_dmr_id_validate("12")
        self.assertFalse(result["valid"])

    def test_brandmeister_lastheard(self):
        payload = [
            {"callsign": "PU2XYZ", "dmr_id": 7241234, "talkgroup": 91,
             "time": "2026-12-07T00:00:00Z", "duration": 5, "slot": 2,
             "source": "repeater"},
        ]
        fetcher = _fake_fetcher_factory({"lastheard": payload})
        result = comint.comint_brandmeister_lastheard("PU2XYZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["entries"][0]["talkgroup"], 91)

    def test_brandmeister_talkgroups(self):
        fetcher = _fake_fetcher_factory({"groups": _BM_GROUPS})
        result = comint.comint_brandmeister_talkgroup_list(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["talkgroups"][0]["id"], 2)


class TestRepeaterBook(unittest.TestCase):
    def test_repeaters_near(self):
        fetcher = _fake_fetcher_factory({"export.php": _REPEATERBOOK_JSON})
        result = comint.comint_repeaterbook_repeaters_near(
            -22.9, -43.2, radius_km=50, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["repeaters"][0]["callsign"], "PU2XYZ")
        self.assertEqual(result["repeaters"][0]["frequency_mhz"], 146.52)

    def test_repeater_search(self):
        fetcher = _fake_fetcher_factory({"export.php": _REPEATERBOOK_JSON})
        result = comint.comint_repeaterbook_repeater_search(
            "PU2XYZ", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["count"], 1)


class TestSpots(unittest.TestCase):
    def test_pskreporter_by_callsign(self):
        fetcher = _fake_fetcher_factory({"pskreporter": _PSK_JSON})
        result = comint.comint_pskreporter_spots_by_callsign(
            "PU2XYZ", hours=24, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["spots"][0]["band_mhz"], 14.074)

    def test_pskreporter_summary(self):
        fetcher = _fake_fetcher_factory({"pskreporter": _PSK_JSON})
        result = comint.comint_pskreporter_band_activity_summary(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_mode"]["FT8"], 2)
        self.assertEqual(len(result["by_band"]), 2)

    def test_rbn_spot_parse(self):
        line = "PU2XYZ,PY,SA,14074.0,20,DL1XYZ,DL,EU,CW,-12,0.5,25,CQ"
        result = comint.comint_rbn_spot_parse(line)
        self.assertTrue(result["ok"])
        self.assertEqual(result["callsign"], "PU2XYZ")
        self.assertEqual(result["freq_mhz"], 14.074)
        self.assertEqual(result["mode"], "CW")

    def test_rbn_spot_parse_bad_columns(self):
        with self.assertRaises(ValidationError):
            comint.comint_rbn_spot_parse("a,b,c")

    def test_rbn_spots_by_callsign(self):
        csv_text = (
            "PU2XYZ,PY,SA,14074.0,20,DL1XYZ,DL,EU,CW,-12,0.5,25,CQ\n"
            "K1ABC,US,NA,14074.0,20,DL1XYZ,DL,EU,CW,-10,0.5,25,CQ\n"
        )
        fetcher = _fake_fetcher_factory({"raw_data": csv_text})
        result = comint.comint_rbn_spots_by_callsign(
            "PU2XYZ", date="2026-12-07", fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_wspr_spots(self):
        fetcher = _fake_fetcher_factory({"wspr.live": _WSPR_JSON})
        result = comint.comint_wspr_spots_by_callsign("PU2XYZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["spots"][0]["distance_km"], 7800)

    def test_wspr_summary(self):
        result = comint.comint_wspr_propagation_summary(_WSPR_JSON["data"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["max_distance_km"], 9800)
        self.assertEqual(result["bands"]["14.096 MHz"], 2)

    def test_wspr_summary_empty(self):
        result = comint.comint_wspr_propagation_summary([])
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 0)

    def test_dxcluster(self):
        fetcher = _fake_fetcher_factory({"dxsd1": _DXWATCH_JSON})
        result = comint.comint_dxcluster_spots_recent(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        result2 = comint.comint_dxcluster_spots_recent(
            band="40m", fetcher=fetcher
        )
        self.assertEqual(result2["count"], 1)

    def test_hf_band_plan(self):
        result = comint.comint_hf_band_plan_lookup(14100.0)
        self.assertTrue(result["found"])
        self.assertEqual(result["band"], "20 m")
        self.assertIn("FT8", result["modes"])

    def test_hf_band_plan_not_found(self):
        result = comint.comint_hf_band_plan_lookup(100.0)
        self.assertFalse(result["found"])

    def test_ncdxf_schedule(self):
        result = comint.comint_ncdxf_beacon_schedule()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 18)
        self.assertEqual(result["beacons"][0]["callsign"], "4U1UN")
        self.assertEqual(len(result["beacons"][0]["slots"]), 5)

    def test_voacap_url(self):
        result = comint.comint_voacap_prediction_url(
            "GG66ab", "FN42ab", month=12, hour_utc=12
        )
        self.assertTrue(result["ok"])
        self.assertIn("voacap.com", result["url"])
        self.assertIn("month=12", result["url"])


class TestShortwaveReceivers(unittest.TestCase):
    def test_station_by_frequency(self):
        fetcher = _fake_fetcher_factory({"shortwavedb": _SHORTWAVE_HTML})
        result = comint.comint_shortwave_station_by_frequency(
            7200.0, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["stations"][0]["station"], "Rádio Teste")

    def test_eibi_parse(self):
        text = (
            "# EiBi\n"
            "7200;0000-0100;1234567;Rádio Teste;Português;Brasil\n"
            "9400;0100-0200;1234567;Rádio Dois;Espanhol;América do Sul\n"
        )
        result = comint.comint_shortwave_schedule_parse_eibi(text)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][0]["frequency_khz"], 7200.0)

    def test_hfcc_parse(self):
        text = (
            "7200;0000-0100;1234567;Rádio Teste;Português;Brasil\n"
        )
        result = comint.comint_shortwave_schedule_parse_hfcc(text)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["entries"][0]["station"], "Rádio Teste")

    def test_broadcast_now(self):
        schedule = [
            {"frequency_khz": 7200.0, "time_utc": "0000-0100",
             "days": "1234567", "station": "Rádio Teste"},
            {"frequency_khz": 9400.0, "time_utc": "1000-1100",
             "days": "1234567", "station": "Rádio Dois"},
        ]
        when = datetime(2026, 12, 7, 0, 30, tzinfo=timezone.utc)
        result = comint.comint_shortwave_broadcast_now(schedule, when=when)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["on_air"][0]["station"], "Rádio Teste")

    def test_time_signal_stations(self):
        result = comint.comint_time_signal_stations()
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["count"], 4)
        wwv = [s for s in result["stations"] if s["station"] == "WWV"][0]
        self.assertIn(10000, wwv["frequencies_khz"])

    def test_priyom_lookup(self):
        payload = {"query": {"search": [
            {"title": "E11", "pageid": 123,
             "snippet": "Estação de números <b>E11</b> inglesa"},
        ]}}
        fetcher = _fake_fetcher_factory({"api.php": payload})
        result = comint.comint_priyom_station_lookup("E11", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["matches"][0]["title"], "E11")

    def test_priyom_not_found(self):
        payload = {"query": {"search": []}}
        fetcher = _fake_fetcher_factory({"api.php": payload})
        result = comint.comint_priyom_station_lookup("ZZZ", fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_kiwisdr_near(self):
        fetcher = _fake_fetcher_factory({"kiwisdr.com": _SDR_HTML})
        result = comint.comint_kiwisdr_receivers_near(
            -22.9, -43.2, fetcher=fetcher
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_websdr_list(self):
        fetcher = _fake_fetcher_factory({"websdr.org": _SDR_HTML})
        result = comint.comint_websdr_receivers_list(fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_sdr_by_frequency(self):
        fetcher = _fake_fetcher_factory({"freqbuddy": _SDR_HTML})
        result = comint.comint_sdr_receiver_by_frequency(7200.0, fetcher=fetcher)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["receivers"][0]["frequency_khz"], 7200.0)

    def test_sources_registry(self):
        self.assertIn("brandmeister", comint.SOURCES)
        self.assertFalse(comint.SOURCES["callook"]["needs_key"])
        self.assertIn(
            "comint_callsign_lookup_callook",
            comint.SOURCES["callook"]["functions"],
        )


if __name__ == "__main__":
    unittest.main()
