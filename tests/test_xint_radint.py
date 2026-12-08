"""Testes de xint_radint — fontes de radar meteorológico (RADINT).

Fixtures sintéticas em memória, sem rede ao vivo: o fetcher é passado
por parâmetro (stubs que devolvem FetchResult prontos).
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_radint as rad
from garbage_intel.net import FetchResult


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


_S3_STATIONS = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>noaa-nexrad-level2</Name>
<Prefix>2026/12/06/</Prefix>
<Delimiter>/</Delimiter>
<CommonPrefixes><Prefix>2026/12/06/KABR/</Prefix></CommonPrefixes>
<CommonPrefixes><Prefix>2026/12/06/KABX/</Prefix></CommonPrefixes>
</ListBucketResult>""".encode("utf-8")

_S3_SCANS = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>noaa-nexrad-level2</Name>
<Prefix>2026/12/06/KABR/</Prefix>
<Contents><Key>2026/12/06/KABR/NWS_NEXRAD_20261206_120000.tar</Key>
<LastModified>2026-12-06T12:05:00.000Z</LastModified><Size>123456</Size></Contents>
<Contents><Key>2026/12/06/KABR/NWS_NEXRAD_20261206_121000.tar</Key>
<LastModified>2026-12-06T12:15:00.000Z</LastModified><Size>234567</Size></Contents>
</ListBucketResult>""".encode("utf-8")

_RAINVIEWER = {
    "version": "1.0.0",
    "generated": 1796000000,
    "host": "https://tilecache.rainviewer.com",
    "radar": {
        "past": [
            {"time": 1795999000, "path": "/v2/radar/1795999000"},
            {"time": 1795998000, "path": "/v2/radar/1795998000"},
        ],
        "nowcast": [{"time": 1796001000, "path": "/v2/radar/1796001000"}],
    },
    "satellite": {"infrared": [{"time": 1795999000, "path": "/v2/satellite/1795999000/0"}]},
}


class NexradTests(unittest.TestCase):
    def test_stations_sucesso(self):
        stub = _Stub(_result(200, _S3_STATIONS))
        out = rad.radint_nexrad_stations("2026-12-06", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["date"], "2026-12-06")
        self.assertEqual(out["stations"], ["KABR", "KABX"])
        self.assertIn("noaa-nexrad-level2.s3.amazonaws.com", stub.calls[0]["url"])
        self.assertIn("prefix=2026%2F12%2F06%2F", stub.calls[0]["url"])
        self.assertIn("delimiter=%2F", stub.calls[0]["url"])
        self.assertEqual(stub.calls[0]["allowed_hosts"], ("noaa-nexrad-level2.s3.amazonaws.com",))

    def test_stations_data_invalida(self):
        with self.assertRaises(ValidationError):
            rad.radint_nexrad_stations("06/12/2026")
        with self.assertRaises(ValidationError):
            rad.radint_nexrad_stations("2026-13-01")

    def test_scan_list_sucesso(self):
        stub = _Stub(_result(200, _S3_SCANS))
        out = rad.radint_nexrad_scan_list("KABR", "2026-12-06", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["station"], "KABR")
        self.assertEqual(len(out["scans"]), 2)
        scan = out["scans"][0]
        self.assertEqual(scan["key"], "2026/12/06/KABR/NWS_NEXRAD_20261206_120000.tar")
        self.assertEqual(scan["size_bytes"], 123456)
        self.assertTrue(scan["url"].startswith("https://noaa-nexrad-level2.s3.amazonaws.com/2026/12/06/KABR/"))
        self.assertIn("prefix=2026%2F12%2F06%2FKABR%2F", stub.calls[0]["url"])

    def test_scan_list_estacao_invalida(self):
        with self.assertRaises(ValidationError):
            rad.radint_nexrad_scan_list("ABR", "2026-12-06")

    def test_scan_list_xml_invalido(self):
        stub = _Stub(_result(200, b"nao e xml"))
        out = rad.radint_nexrad_scan_list("KABR", "2026-12-06", fetcher=stub)
        self.assertFalse(out["ok"])

    def test_stations_erro_http(self):
        stub = _Stub(_result(403, b"{}"))
        out = rad.radint_nexrad_stations("2026-12-06", fetcher=stub)
        self.assertFalse(out["ok"])
        self.assertIn("403", out["error"])


class RainViewerTests(unittest.TestCase):
    def test_radar_sucesso(self):
        stub = _Stub(_result(200, _json_body(_RAINVIEWER)))
        out = rad.radint_rainviewer_radar(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["generated"], 1796000000)
        self.assertEqual(len(out["radar_past"]), 2)
        self.assertEqual(len(out["radar_nowcast"]), 1)
        frame = out["radar_past"][0]
        self.assertEqual(frame["time"], 1795999000)
        self.assertEqual(
            frame["tile_url_template"],
            "https://tilecache.rainviewer.com/v2/radar/1795999000/256/{z}/{x}/{y}/2/1_1.png",
        )
        self.assertEqual(len(out["satellite_infrared"]), 1)
        self.assertIn("api.rainviewer.com/public/weather-maps.json", stub.calls[0]["url"])

    def test_radar_json_invalido(self):
        stub = _Stub(_result(200, b"{invalido"))
        out = rad.radint_rainviewer_radar(fetcher=stub)
        self.assertFalse(out["ok"])


class SourcesTests(unittest.TestCase):
    def test_sources_cobrem_funcoes(self):
        listed = {fn for info in rad.SOURCES.values() for fn in info["functions"]}
        self.assertEqual(listed, set(rad.__all__))


if __name__ == "__main__":
    unittest.main()
