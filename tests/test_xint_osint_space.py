"""Testes de xint_osint_space — espaço.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_space as space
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


_LAUNCH_UPCOMING = {
    "count": 1,
    "results": [
        {
            "id": "abc-1",
            "name": "Falcon 9 | Starlink",
            "net": "2026-12-10T10:00:00Z",
            "rocket": {"configuration": {"full_name": "Falcon 9 Block 5"}},
            "pad": {"name": "SLC-40", "location": {"name": "Cape Canaveral"}},
            "launch_service_provider": {"name": "SpaceX"},
            "mission": {"name": "Starlink", "orbit": {"name": "LEO"}},
            "status": {"name": "Go"},
        }
    ],
}

_SPACEX_LAUNCHES = [
    {
        "id": "launch-1",
        "name": "Starlink 6-1",
        "date_utc": "2026-12-01T00:00:00Z",
        "success": True,
        "rocket": "rocket-1",
        "details": "Lançamento de teste.",
    }
]

_SPACEX_ROCKET = {
    "id": "rocket-1",
    "name": "Falcon 9",
    "height": {"meters": 70},
    "mass": {"kg": 549054},
    "engines": {"number": 9, "type": "merlin"},
    "first_flight": "2010-06-04",
    "active": True,
}

_SPACEX_STARLINK = {
    "totalDocs": 2,
    "docs": [
        {"id": "sat-1", "version": "v1.0", "launch": "launch-1", "height_km": 550, "velocity_kms": 7.6},
        {"id": "sat-2", "version": "v1.0", "launch": "launch-1", "height_km": 550, "velocity_kms": 7.6},
    ],
}

_ISS_NOW = {
    "timestamp": 1700000000,
    "iss_position": {"latitude": "-10.5", "longitude": "-40.2"},
    "message": "success",
}

_ISS_PEOPLE = {
    "number": 2,
    "people": [
        {"name": "Astronauta Teste", "craft": "ISS"},
        {"name": "Cosmonauta Teste", "craft": "ISS"},
    ],
}

_SBDB = {
    "object": {
        "fullname": "433 Eros (A898 PA)",
        "des": "433",
        "pha": "N",
        "orbit": {
            "elements": [
                {"label": "a", "value": "1.458"},
                {"label": "e", "value": "0.223"},
            ],
            "orbit_class": {"name": "Amor"},
        },
        "phys_par": [{"name": "diameter", "value": "16.8"}],
    }
}

_CAD = {
    "count": 1,
    "fields": ["des", "cd", "dist", "v_rel", "diameter"],
    "data": [["433", "2026-12-15 10:00", "0.02", "12.5", "16.8"]],
}

_SATNOGS = [
    {
        "id": 99,
        "start": "2026-12-01T10:00:00Z",
        "ground_station": "Estação Teste",
        "client_url": "https://network.satnogs.org/observations/99/",
    }
]


class LaunchLibraryTest(unittest.TestCase):
    """Próximos lançamentos e detalhe no Launch Library 2."""

    def test_upcoming_ok(self):
        stub = _RouteStub({"thespacedevs.com": _result(body=_json_body(_LAUNCH_UPCOMING))})
        out = space.osint_space_launch_library_upcoming(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        launch = out["lancamentos"][0]
        self.assertEqual(launch["nome"], "Falcon 9 | Starlink")
        self.assertEqual(launch["foguete"], "Falcon 9 Block 5")
        self.assertEqual(launch["agencia"], "SpaceX")
        self.assertIn("upcoming", stub.calls[0]["url"])

    def test_detail_ok(self):
        stub = _RouteStub({"thespacedevs.com": _result(body=_json_body(_LAUNCH_UPCOMING["results"][0]))})
        out = space.osint_space_launch_library_detail("abc-1", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["lancamento"]["orbita"], "LEO")
        self.assertEqual(out["lancamento"]["status"], "Go")


class SpacexTest(unittest.TestCase):
    """Lançamentos, foguetes e Starlink na SpaceX API."""

    def test_launches_ok(self):
        stub = _RouteStub({"api.spacexdata.com/v4/launches": _result(body=_json_body(_SPACEX_LAUNCHES))})
        out = space.osint_space_spacex_launches("past", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["lancamentos"][0]["nome"], "Starlink 6-1")
        self.assertTrue(out["lancamentos"][0]["sucesso"])
        self.assertIn("launches/past", stub.calls[0]["url"])

    def test_launches_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            space.osint_space_spacex_launches("futuro")

    def test_rocket_ok(self):
        stub = _RouteStub({"api.spacexdata.com/v4/rockets": _result(body=_json_body(_SPACEX_ROCKET))})
        out = space.osint_space_spacex_rocket("rocket-1", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["foguete"]["altura_m"], 70)
        self.assertEqual(out["foguete"]["motores"], 9)

    def test_starlink_ok(self):
        stub = _RouteStub({"api.spacexdata.com/v4/starlink": _result(body=_json_body(_SPACEX_STARLINK))})
        out = space.osint_space_spacex_starlink(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["por_versao"], {"v1.0": 2})
        self.assertEqual(len(out["satelites"]), 2)
        self.assertEqual(stub.calls[0]["method"], "POST")


class IssTest(unittest.TestCase):
    """Posição da ISS e pessoas no espaço (Open Notify)."""

    def test_position_ok(self):
        stub = _RouteStub({"api.open-notify.org/iss-now": _result(body=_json_body(_ISS_NOW))})
        out = space.osint_space_iss_position(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["iss"]["latitude"], -10.5)
        self.assertEqual(out["iss"]["longitude"], -40.2)
        self.assertIsNone(out["iss"]["altitude_km"])
        self.assertIsNone(out["iss"]["velocidade_kms"])

    def test_people_ok(self):
        stub = _RouteStub({"api.open-notify.org/astros": _result(body=_json_body(_ISS_PEOPLE))})
        out = space.osint_space_iss_people(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["pessoas"][0]["nave"], "ISS")


class SbdbTest(unittest.TestCase):
    """Asteroide e aproximações no JPL SBDB."""

    def test_asteroid_ok(self):
        stub = _RouteStub({"ssd-api.jpl.nasa.gov/sbdb": _result(body=_json_body(_SBDB))})
        out = space.osint_space_asteroid_sbdb("433", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["objeto"]["nome"], "433 Eros (A898 PA)")
        self.assertEqual(out["objeto"]["diametro_km"], 16.8)
        self.assertEqual(out["objeto"]["orbita"]["a"], "1.458")
        self.assertEqual(out["objeto"]["classe_orbita"], "Amor")

    def test_close_approach_ok(self):
        stub = _RouteStub({"ssd-api.jpl.nasa.gov/cad": _result(body=_json_body(_CAD))})
        out = space.osint_space_asteroid_close_approach("2026-12-01", "2026-12-31", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["aproximacoes"][0]["distancia_au"], 0.02)
        self.assertEqual(out["aproximacoes"][0]["velocidade_kms"], 12.5)

    def test_close_approach_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            space.osint_space_asteroid_close_approach("2026-12-31", "2026-12-01")


class SatnogsTest(unittest.TestCase):
    """Observações de satélite no SatNOGS."""

    def test_observations_ok(self):
        stub = _RouteStub({"network.satnogs.org": _result(body=_json_body(_SATNOGS))})
        out = space.osint_space_satnogs_observations(25544, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["observacoes"][0]["id"], 99)
        self.assertEqual(out["observacoes"][0]["estacao"], "Estação Teste")
        self.assertIn("satellite=25544", stub.calls[0]["url"])

    def test_norad_invalido(self):
        with self.assertRaises(ValidationError):
            space.osint_space_satnogs_observations(0)

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = space.osint_space_iss_people(fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
