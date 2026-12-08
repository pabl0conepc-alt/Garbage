"""Testes de xint_irint — fontes térmicas/infravermelhas (IRINT).

Fixtures sintéticas em memória, sem rede ao vivo: o fetcher é passado
por parâmetro (stubs que devolvem FetchResult prontos).
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_irint as ir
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


class _Stub:
    """Stub de fetcher: devolve sempre o mesmo FetchResult e grava a chamada."""

    def __init__(self, result: FetchResult):
        self.result = result
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.result


_FIRMS_CSV = (
    "latitude,longitude,brightness,scan,track,acq_date,acq_time,satellite,instrument,confidence,version,bright_t31,frp,daynight\n"
    "-22.9,-43.2,320.5,1.0,1.0,2026-12-06,1200,Suomi NPP,VIIRS,high,2.0,290.0,15.5,D\n"
    "-22.95,-43.25,330.0,1.0,1.0,2026-12-06,1300,Suomi NPP,VIIRS,high,2.0,295.0,22.0,D\n"
    "-23.5,-46.6,300.0,1.0,1.0,2026-12-06,1400,Suomi NPP,VIIRS,high,2.0,285.0,9.0,D\n"
    "-22.8,-43.1,310.0,1.0,1.0,2026-12-05,1100,Suomi NPP,VIIRS,high,2.0,288.0,5.0,D\n"
).encode("utf-8")

_STAC_RESPONSE = {
    "type": "FeatureCollection",
    "features": [
        {
            "id": "LC08_L2SP_217075_20261120_02_T1",
            "collection": "landsat-c2l2-st",
            "bbox": [-44.0, -23.5, -43.0, -22.5],
            "properties": {
                "datetime": "2026-11-20T12:34:56Z",
                "eo:cloud_cover": 5.2,
                "landsat:scene_id": "LC08_L2SP_217075_20261120_02_T1",
                "landsat:wrs_path": 217,
                "landsat:wrs_row": 75,
            },
            "assets": {
                "thermal": {"href": "https://exemplo.test/thermal.tif"}
            },
        }
    ],
}


class FirmsTests(unittest.TestCase):
    def test_hotspot_series_sucesso(self):
        stub = _Stub(_result(200, _FIRMS_CSV))
        out = ir.irint_firms_hotspot_series(
            [-44.0, -23.5, -43.0, -22.5], sensor="viirs-snpp", days=7, fetcher=stub
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["sensor"], "viirs-snpp")
        self.assertEqual(out["days"], 7)
        # A linha de -46.6 fica fora da bbox e não entra na contagem.
        self.assertEqual(out["total_hotspots"], 3)
        self.assertEqual(len(out["daily"]), 2)
        self.assertEqual(out["daily"][0]["date"], "2026-12-05")
        self.assertEqual(out["daily"][0]["count"], 1)
        self.assertEqual(out["daily"][1]["date"], "2026-12-06")
        self.assertEqual(out["daily"][1]["count"], 2)
        self.assertEqual(out["daily"][1]["max_frp"], 22.0)
        self.assertEqual(out["daily"][1]["mean_brightness"], 325.25)
        self.assertIn("firms.modaps.eosdis.nasa.gov", stub.calls[0]["url"])
        self.assertIn("SUOMI_VIIRS_C2_Global_7d.csv", stub.calls[0]["url"])

    def test_hotspot_series_sensor_invalido(self):
        with self.assertRaises(ValidationError):
            ir.irint_firms_hotspot_series([-44, -23, -43, -22], sensor="landsat")

    def test_hotspot_series_days_invalido(self):
        with self.assertRaises(ValidationError):
            ir.irint_firms_hotspot_series([-44, -23, -43, -22], days=3)

    def test_hotspot_series_bbox_invalida(self):
        with self.assertRaises(ValidationError):
            ir.irint_firms_hotspot_series([-43, -22, -44, -23])

    def test_hotspot_series_erro_rede(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = ir.irint_firms_hotspot_series([-44, -23, -43, -22], fetcher=_Raising())
        self.assertFalse(out["ok"])


class LandsatTests(unittest.TestCase):
    def test_thermal_scenes_sucesso(self):
        stub = _Stub(_result(200, _json_body(_STAC_RESPONSE)))
        out = ir.irint_landsat_thermal_scenes(
            [-44.0, -23.5, -43.0, -22.5], "2026-11-01", "2026-12-01", fetcher=stub
        )
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["scenes"]), 1)
        scene = out["scenes"][0]
        self.assertEqual(scene["id"], "LC08_L2SP_217075_20261120_02_T1")
        self.assertEqual(scene["cloud_cover"], 5.2)
        self.assertEqual(scene["wrs_path"], 217)
        self.assertEqual(scene["thermal_asset_url"], "https://exemplo.test/thermal.tif")
        call = stub.calls[0]
        self.assertIn("landsatlook.usgs.gov/stac-server/search", call["url"])
        self.assertEqual(call.get("method"), "POST")
        body = json.loads(call["body"].decode("utf-8"))
        self.assertEqual(body["collections"], ["landsat-c2l2-st"])
        self.assertEqual(body["bbox"], [-44.0, -23.5, -43.0, -22.5])
        self.assertEqual(body["datetime"], "2026-11-01T00:00:00Z/2026-12-01T23:59:59Z")

    def test_thermal_scenes_intervalo_invalido(self):
        with self.assertRaises(ValidationError):
            ir.irint_landsat_thermal_scenes([-44, -23, -43, -22], "2026-12-01", "2026-11-01")

    def test_thermal_scenes_nuvem_invalida(self):
        with self.assertRaises(ValidationError):
            ir.irint_landsat_thermal_scenes([-44, -23, -43, -22], "2026-11-01", "2026-12-01", max_cloud=150)


class SourcesTests(unittest.TestCase):
    def test_sources_cobrem_funcoes(self):
        listed = {fn for info in ir.SOURCES.values() for fn in info["functions"]}
        self.assertEqual(listed, set(ir.__all__))


if __name__ == "__main__":
    unittest.main()
