"""Testes de xint_osint_transport — transporte.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_transport as transport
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


_DIGITRAFFIC_LIVE = [
    {
        "trainNumber": 42,
        "cancelled": False,
        "timeTableRows": [
            {
                "stationShortCode": "HKI",
                "liveEstimateTime": "2026-12-07T10:05:00Z",
                "differenceInMinutes": 5,
            }
        ],
    }
]

_DIGITRAFFIC_TRAIN = {
    "trainNumber": 42,
    "timeTableRows": [
        {
            "stationShortCode": "HKI",
            "type": "DEPARTURE",
            "scheduledTime": "2026-12-07T10:00:00Z",
            "liveEstimateTime": "2026-12-07T10:05:00Z",
            "differenceInMinutes": 5,
            "cancelled": False,
        },
        {
            "stationShortCode": "TPE",
            "type": "ARRIVAL",
            "scheduledTime": "2026-12-07T12:00:00Z",
            "liveEstimateTime": None,
            "actualTime": None,
            "differenceInMinutes": 0,
            "cancelled": False,
        },
    ],
}

_DIGITRAFFIC_MARINE = [
    {"mmsi": 230123456, "name": "Navio Teste", "lat": 60.1, "lon": 24.9, "sog": 12.5, "cog": 90.0}
]

_TFL_STATUS = [
    {
        "name": "Central",
        "lineStatuses": [
            {"statusSeverityDescription": "Good Service", "reason": None}
        ],
    }
]

_TFL_ARRIVALS = [
    {
        "lineName": "Central",
        "destinationName": "Epping",
        "timeToStation": 180,
        "platformName": "Platform 1",
    },
    {
        "lineName": "Central",
        "destinationName": "West Ruislip",
        "timeToStation": 600,
        "platformName": "Platform 2",
    },
]

_TFL_JOURNEY = {
    "journeys": [
        {
            "duration": 25,
            "legs": [
                {
                    "mode": {"name": "tube"},
                    "instruction": {"summary": "Central line to Oxford Circus"},
                    "duration": 20,
                },
                {
                    "mode": {"name": "walking"},
                    "instruction": {"summary": "Walk to destination"},
                    "duration": 5,
                },
            ],
        }
    ]
}

_MBTA = {
    "data": [
        {
            "attributes": {"arrival_time": "2999-01-01T10:00:00-05:00"},
            "relationships": {
                "route": {"data": {"id": "Red"}},
                "trip": {"data": {"id": "trip-1"}},
            },
        }
    ],
    "included": [
        {
            "type": "route",
            "id": "Red",
            "attributes": {"long_name": "Red Line", "short_name": "Red"},
        },
        {
            "type": "trip",
            "id": "trip-1",
            "attributes": {"headsign": "Alewife"},
        },
    ],
}

_IRAIL = {
    "connection": [
        {
            "departure": {"time": "10:00"},
            "arrival": {"time": "11:30"},
            "duration": "5400",
            "vias": {"via": [{"station": "Gent"}]},
        }
    ]
}

_DBREST = [
    {
        "line": {"name": "ICE 123"},
        "direction": "München Hbf",
        "when": "2026-12-07T10:05:00+01:00",
        "plannedWhen": "2026-12-07T10:00:00+01:00",
        "delay": 300,
    }
]

_VALHALLA = {
    "trip": [
        {
            "summary": {"length": 12.5, "time": 900},
            "shape": "polyline-teste",
        }
    ]
}

_CKAN_VRA = {
    "result": {
        "results": [
            {"resources": [{"format": "CSV", "url": "https://dados.gov.br/anac/vra.csv"}]}
        ]
    }
}

_VRA_CSV = (
    "empresa;origem;destino;frequencia;data\n"
    "LATAM;GRU;SDU;Diário;2026-12-01\n"
    "GOL;GRU;CNF;Diário;2026-12-01\n"
).encode("utf-8")


class DigitrafficTest(unittest.TestCase):
    """Trens ao vivo, trem por número e navios no DigiTraffic."""

    def test_trains_ok(self):
        stub = _RouteStub({"rata.digitraffic.fi": _result(body=_json_body(_DIGITRAFFIC_LIVE))})
        out = transport.osint_transport_digitraffic_trains(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["trens"][0]["numero"], 42)
        self.assertEqual(out["trens"][0]["estacao"], "HKI")
        self.assertEqual(out["trens"][0]["atraso_min"], 5)

    def test_train_ok(self):
        stub = _RouteStub({"rata.digitraffic.fi": _result(body=_json_body(_DIGITRAFFIC_TRAIN))})
        out = transport.osint_transport_digitraffic_train(42, "2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["trem"]["paradas"]), 2)
        self.assertEqual(out["trem"]["paradas"][0]["horario_real"], "2026-12-07T10:05:00Z")
        self.assertIn("trains/2026-12-07/42", stub.calls[0]["url"])

    def test_marine_ok(self):
        stub = _RouteStub({"meri.digitraffic.fi": _result(body=_json_body(_DIGITRAFFIC_MARINE))})
        out = transport.osint_transport_digitraffic_marine_vessels(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["navios"][0]["mmsi"], 230123456)
        self.assertEqual(out["navios"][0]["velocidade_nos"], 12.5)


class TflTest(unittest.TestCase):
    """Status de linhas, chegadas e rotas na TfL."""

    def test_line_status_ok(self):
        stub = _RouteStub({"api.tfl.gov.uk": _result(body=_json_body(_TFL_STATUS))})
        out = transport.osint_transport_tfl_line_status(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["linhas"][0]["linha"], "Central")
        self.assertEqual(out["linhas"][0]["status"], "Good Service")

    def test_line_status_modo(self):
        stub = _RouteStub({"api.tfl.gov.uk": _result(body=_json_body(_TFL_STATUS))})
        out = transport.osint_transport_tfl_line_status("tube", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertIn("Line/Mode/tube/Status", stub.calls[0]["url"])

    def test_arrivals_ok(self):
        stub = _RouteStub({"api.tfl.gov.uk": _result(body=_json_body(_TFL_ARRIVALS))})
        out = transport.osint_transport_tfl_arrivals("490008660N", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["chegadas"][0]["minutos"], 3.0)
        self.assertEqual(out["chegadas"][1]["destino"], "West Ruislip")

    def test_journey_ok(self):
        stub = _RouteStub({"api.tfl.gov.uk": _result(body=_json_body(_TFL_JOURNEY))})
        out = transport.osint_transport_tfl_journey("Heathrow", "Oxford Circus", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["rotas"][0]["duracao_min"], 25)
        self.assertEqual(out["rotas"][0]["modos"], ["tube", "walking"])


class MbtaTest(unittest.TestCase):
    """Previsões de chegada do MBTA."""

    def test_predictions_ok(self):
        stub = _RouteStub({"api-v3.mbta.com": _result(body=_json_body(_MBTA))})
        out = transport.osint_transport_mbta_predictions("place-sstat", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["previsoes"][0]["rota"], "Red Line")
        self.assertEqual(out["previsoes"][0]["destino"], "Alewife")
        self.assertGreater(out["previsoes"][0]["minutos"], 0)


class IrailTest(unittest.TestCase):
    """Conexões de trem na Bélgica (iRail)."""

    def test_connections_ok(self):
        stub = _RouteStub({"api.irail.be": _result(body=_json_body(_IRAIL))})
        out = transport.osint_transport_irail_connections("Brussel-Centraal", "Antwerpen-Centraal", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["conexoes"][0]["partida"], "10:00")
        self.assertEqual(out["conexoes"][0]["trocas"], 1)
        self.assertEqual(out["conexoes"][0]["duracao_min"], 5400)

    def test_data_hora_invalida(self):
        with self.assertRaises(ValidationError):
            transport.osint_transport_irail_connections("A", "B", data_hora="2026-12-07")


class DbrestTest(unittest.TestCase):
    """Partidas da Deutsche Bahn (transport.rest)."""

    def test_departures_ok(self):
        stub = _RouteStub({"transport.rest": _result(body=_json_body(_DBREST))})
        out = transport.osint_transport_dbrest_departures("8000105", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["partidas"][0]["linha"], "ICE 123")
        self.assertEqual(out["partidas"][0]["atraso_min"], 5.0)


class ValhallaTest(unittest.TestCase):
    """Rota no Valhalla (demo OSM)."""

    def test_route_ok(self):
        stub = _RouteStub({"valhalla1.openstreetmap.de": _result(body=_json_body(_VALHALLA))})
        out = transport.osint_transport_valhalla_route(52.5, 13.4, 52.6, 13.5, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["rota"]["distancia_km"], 12.5)
        self.assertEqual(out["rota"]["tempo_min"], 15.0)
        self.assertEqual(stub.calls[0]["method"], "POST")

    def test_latlon_invalida(self):
        with self.assertRaises(ValidationError):
            transport.osint_transport_valhalla_route(100, 0, 0, 0)


class AnacTest(unittest.TestCase):
    """Voos regulares ativos (ANAC VRA)."""

    def test_vra_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_VRA)),
            "vra.csv": _result(body=_VRA_CSV),
        })
        out = transport.osint_transport_anac_vra("GRU-SDU", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["voos"][0]["empresa"], "LATAM")

    def test_vra_rota_invalida(self):
        with self.assertRaises(ValidationError):
            transport.osint_transport_anac_vra("GRU")

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = transport.osint_transport_tfl_line_status(fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
