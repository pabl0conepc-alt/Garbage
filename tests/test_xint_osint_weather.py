"""Testes de xint_osint_weather — clima.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_weather as weather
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


_OPENMETEO = {
    "current": {"european_aqi": 42, "pm2_5": 12.5, "ozone": 60.0},
    "hourly": {
        "alder_pollen": [1.2],
        "birch_pollen": [0.0],
        "grass_pollen": [3.4],
    },
}

_BRIGHTSKY = {
    "weather": [
        {
            "timestamp": "2026-12-07T10:00:00+01:00",
            "temperature": 8.5,
            "precipitation": 0.0,
            "wind_speed": 12.0,
            "condition": "dry",
        }
    ]
}

_NASA_POWER = {
    "properties": {
        "parameter": {
            "T2M": {"20261201": 25.0, "20261202": 26.5},
            "ALLSKY_SFC_SW_DWN": {"20261201": 5.2, "20261202": 5.8},
        }
    }
}

_CPTEC_CIDADES = """<?xml version="1.0" encoding="UTF-8"?>
<cidades><cidade><nome>São Gonçalo</nome><uf>RJ</uf><id>1234</id></cidade></cidades>
""".encode("utf-8")

_CPTEC_PREVISAO = """<?xml version="1.0" encoding="UTF-8"?>
<cidade><nome>São Gonçalo</nome><uf>RJ</uf>
<previsao><dia>2026-12-07</dia><tempo>pn</tempo><maxima>30</maxima><minima>22</minima><iuv>8.0</iuv></previsao>
<previsao><dia>2026-12-08</dia><tempo>pc</tempo><maxima>29</maxima><minima>21</minima><iuv>7.0</iuv></previsao>
</cidade>""".encode("utf-8")

_SWPC_KP = [
    {"time_tag": "2026-12-07T00:00:00Z", "kp_index": 2.33},
    {"time_tag": "2026-12-07T03:00:00Z", "kp_index": 3.67},
]

_SWPC_AURORA = {
    "coordinates": [[65.0, -20.0, 45.0], [70.0, 10.0, 80.0], [60.0, 0.0, 10.0]],
}

_COOPS = {
    "predictions": [
        {"t": "2026-12-07 06:00", "v": "1.2", "type": "H"},
        {"t": "2026-12-07 12:00", "v": "0.3", "type": "L"},
    ]
}


class OpenMeteoTest(unittest.TestCase):
    """Qualidade do ar e pólen no Open-Meteo."""

    def test_air_quality_ok(self):
        stub = _RouteStub({"air-quality-api.open-meteo.com": _result(body=_json_body(_OPENMETEO))})
        out = weather.osint_weather_openmeteo_air_quality(-22.8, -43.0, fetcher=stub)
        self.assertTrue(out["ok"])
        qa = out["qualidade_ar"]
        self.assertEqual(qa["aqi"], 42)
        self.assertEqual(qa["pm25"], 12.5)
        self.assertEqual(qa["polen"]["grass_pollen"], 3.4)

    def test_latlon_invalida(self):
        with self.assertRaises(ValidationError):
            weather.osint_weather_openmeteo_air_quality(-100, 0)


class BrightskyTest(unittest.TestCase):
    """Previsão horária no Bright Sky."""

    def test_forecast_ok(self):
        stub = _RouteStub({"api.brightsky.dev": _result(body=_json_body(_BRIGHTSKY))})
        out = weather.osint_weather_brightsky_forecast(52.5, 13.4, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["previsao"][0]["temperatura_c"], 8.5)
        self.assertEqual(out["previsao"][0]["vento_kmh"], 12.0)


class NasaPowerTest(unittest.TestCase):
    """Séries diárias no NASA POWER."""

    def test_power_ok(self):
        stub = _RouteStub({"power.larc.nasa.gov": _result(body=_json_body(_NASA_POWER))})
        out = weather.osint_weather_nasa_power(-22.8, -43.0, "2026-12-01", "2026-12-02", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["serie"]), 2)
        self.assertEqual(out["serie"][0]["data"], "2026-12-01")
        self.assertEqual(out["serie"][1]["radiacao_kwh_m2"], 5.8)

    def test_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            weather.osint_weather_nasa_power(0, 0, "2026-12-02", "2026-12-01")


class CptecTest(unittest.TestCase):
    """Previsão por cidade no CPTEC."""

    def test_city_ok(self):
        stub = _RouteStub({
            "listaCidades": _result(body=_CPTEC_CIDADES),
            "previsao.xml": _result(body=_CPTEC_PREVISAO),
        })
        out = weather.osint_weather_cptec_city("São Gonçalo", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["cidade"], "São Gonçalo")
        self.assertEqual(len(out["previsao"]), 2)
        self.assertEqual(out["previsao"][0]["temperatura_max_c"], 30)
        self.assertEqual(out["previsao"][0]["condicao"], "pn")

    def test_cidade_nao_encontrada(self):
        stub = _RouteStub({
            "listaCidades": _result(body=b'<?xml version="1.0"?><cidades></cidades>'),
        })
        out = weather.osint_weather_cptec_city("Inexistente", fetcher=stub)
        self.assertFalse(out["ok"])


class SwpcTest(unittest.TestCase):
    """Índice Kp e aurora no NOAA SWPC."""

    def test_kp_ok(self):
        stub = _RouteStub({"planetary_k_index": _result(body=_json_body(_SWPC_KP))})
        out = weather.osint_weather_swpc_kp(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["kp"]["valor"], 3.67)

    def test_aurora_ok(self):
        stub = _RouteStub({"ovation_aurora": _result(body=_json_body(_SWPC_AURORA))})
        out = weather.osint_weather_swpc_aurora(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["aurora"]["probabilidade_maxima"], 80.0)
        self.assertEqual(out["aurora"]["pontos"], 3)


class TidesTest(unittest.TestCase):
    """Previsão de marés no NOAA CO-OPS."""

    def test_predictions_ok(self):
        stub = _RouteStub({"tidesandcurrents.noaa.gov": _result(body=_json_body(_COOPS))})
        out = weather.osint_weather_tides_predictions("8518750", "2026-12-07", "2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["mares"]), 2)
        self.assertEqual(out["mares"][0]["altura_m"], 1.2)
        self.assertEqual(out["mares"][0]["tipo"], "H")
        self.assertIn("station=8518750", stub.calls[0]["url"])

    def test_estacao_invalida(self):
        with self.assertRaises(ValidationError):
            weather.osint_weather_tides_predictions("abc", "2026-12-07", "2026-12-07")

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = weather.osint_weather_swpc_kp(fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
