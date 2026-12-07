"""Testes dos conectores OSINT de imagens, vídeo e geoint (área 10).

Fixtures 100% sintéticas e inventadas, sem rede ao vivo: o FETCH do
módulo é substituído por stubs que devolvem FetchResult.
"""

import hashlib
import json
import os
import unittest
from unittest.mock import patch
from urllib.parse import unquote_plus

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_geoint as geoint
from garbage_intel.net import FetchResult, NetworkError

IMAGE_URL = "https://exemplo.com/foto.jpg"
BBOX_SP = (-47.0, -24.0, -46.0, -23.0)  # região de São Paulo (fictícia p/ teste)


def result(url, status, body, headers=None):
    """Monta um FetchResult sintético."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


def stub_fetch(mapping):
    """Stub de FETCH: devolve o FetchResult da URL exata ou 404.

    ``mapping`` é um dict URL -> FetchResult, ou uma função
    ``(url, **options) -> FetchResult``.
    """
    def fetch(url, **options):
        if callable(mapping):
            return mapping(url, **options)
        return mapping.get(url, result(url, 404, b""))
    return fetch


def json_result(url, payload, status=200, headers=None):
    return result(url, status, json.dumps(payload), headers)


def raising_fetch(exc):
    def fetch(url, **options):
        raise exc
    return fetch


class YandexTests(unittest.TestCase):
    def test_search_url_builder(self):
        found = geoint.yandex_image_search_url(IMAGE_URL)
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "yandex_images")
        self.assertIn("yandex.com/images/search", found["search_url"])
        self.assertIn("rpt=imageview", found["search_url"])

    def test_search_url_invalid(self):
        with self.assertRaises(ValidationError):
            geoint.yandex_image_search_url("ftp://exemplo.com/foto.jpg")
        with self.assertRaises(ValidationError):
            geoint.yandex_image_search_url("")

    def test_reverse_search_success_parses_page(self):
        page = (
            "<html><head><title>Yandex Images</title></head><body>"
            '<div class="serp-item"></div><div class="serp-item"></div>'
            "</body></html>"
        )
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 200, page)
        )):
            found = geoint.yandex_reverse_image_search(IMAGE_URL)
        self.assertTrue(found["ok"])
        self.assertTrue(found["fetched"])
        self.assertEqual(found["result_items_found"], 2)
        self.assertEqual(found["page_title"], "Yandex Images")

    def test_reverse_search_rate_limited(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(
                url, 429, b"", {"Retry-After": "120"}
            )
        )):
            found = geoint.yandex_reverse_image_search(IMAGE_URL)
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["retry_after_seconds"], 120)
        # A URL de busca continua disponível para uso manual.
        self.assertIn("yandex.com/images/search", found["search_url"])

    def test_reverse_search_network_failure(self):
        with patch.object(geoint, "FETCH", raising_fetch(
            NetworkError("tempo esgotado")
        )):
            found = geoint.yandex_reverse_image_search(IMAGE_URL)
        self.assertFalse(found["ok"])
        self.assertFalse(found["fetched"])
        self.assertIn("search_url", found)


class OpenMeteoTests(unittest.TestCase):
    FORECAST = {
        "timezone": "America/Sao_Paulo",
        "current": {
            "temperature_2m": 25.5,
            "relative_humidity_2m": 60,
            "wind_speed_10m": 12.0,
            "weather_code": 1,
            "time": "2026-12-07T10:00",
        },
        "hourly": {
            "time": ["2026-12-07T10:00", "2026-12-07T11:00"],
            "temperature_2m": [25.5, 26.0],
            "precipitation_probability": [10, 20],
        },
    }

    def test_forecast_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, self.FORECAST)
        )):
            found = geoint.openmeteo_forecast(-23.55, -46.63)
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "open_meteo")
        self.assertEqual(found["current"]["temperature_2m"], 25.5)
        self.assertEqual(len(found["hourly"]["time"]), 2)

    def test_forecast_uses_allowed_hosts(self):
        seen = {}

        def fetch(url, **options):
            seen["hosts"] = options.get("allowed_hosts")
            return json_result(url, self.FORECAST)

        with patch.object(geoint, "FETCH", fetch):
            geoint.openmeteo_forecast(-23.55, -46.63)
        self.assertIn("api.open-meteo.com", seen["hosts"])

    def test_forecast_invalid_lat(self):
        with self.assertRaises(ValidationError):
            geoint.openmeteo_forecast(91, -46.63)
        with self.assertRaises(ValidationError):
            geoint.openmeteo_forecast("abc", -46.63)

    def test_forecast_days_out_of_range(self):
        with self.assertRaises(ValidationError):
            geoint.openmeteo_forecast(-23.55, -46.63, days=20)

    def test_forecast_http_404(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 404, b"")
        )):
            found = geoint.openmeteo_forecast(-23.55, -46.63)
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 404)

    def test_forecast_invalid_json(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 200, b"{json quebrado")
        )):
            found = geoint.openmeteo_forecast(-23.55, -46.63)
        self.assertFalse(found["ok"])
        self.assertIn("JSON", found["error"])

    def test_archive_success(self):
        payload = {
            "daily": {
                "time": ["2026-01-01", "2026-01-02"],
                "temperature_2m_max": [30.0, 31.0],
                "temperature_2m_min": [20.0, 21.0],
                "precipitation_sum": [0.0, 2.5],
            }
        }
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, payload)
        )):
            found = geoint.openmeteo_archive(-23.55, -46.63, "2026-01-01", "2026-01-02")
        self.assertTrue(found["ok"])
        self.assertEqual(found["daily"]["temperature_2m_max"], [30.0, 31.0])

    def test_archive_inverted_range(self):
        with self.assertRaises(ValidationError):
            geoint.openmeteo_archive(-23.55, -46.63, "2026-01-02", "2026-01-01")

    def test_archive_before_1940(self):
        with self.assertRaises(ValidationError):
            geoint.openmeteo_archive(-23.55, -46.63, "1939-12-31", "1940-01-02")

    def test_archive_future_end(self):
        with self.assertRaises(ValidationError):
            geoint.openmeteo_archive(-23.55, -46.63, "2026-01-01", "2999-01-01")


class FirmsTests(unittest.TestCase):
    CSV = (
        "latitude,longitude,brightness,scan,track,acq_date,acq_time,"
        "satellite,instrument,confidence,version,bright_t31,frp,daynight\n"
        "-23.550,-46.630,320.5,1.0,1.0,2026-12-07,1200,N, VIIRS,high,2.0,290.0,15.2,D\n"
        "10.000,10.000,300.0,1.0,1.0,2026-12-07,1200,N, VIIRS,high,2.0,290.0,5.0,D\n"
        "-23.600,-46.700,310.0,1.0,1.0,2026-12-07,1300,N, VIIRS,nominal,2.0,285.0,8.0,N\n"
    )

    def test_active_fires_filters_bbox(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 200, self.CSV)
        )):
            found = geoint.firms_active_fires(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "nasa_firms")
        self.assertEqual(found["fire_count"], 2)
        self.assertEqual(found["fires"][0]["latitude"], -23.55)
        self.assertEqual(found["fires"][0]["frp"], 15.2)

    def test_active_fires_limit(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 200, self.CSV)
        )):
            found = geoint.firms_active_fires(BBOX_SP, limit=1)
        self.assertEqual(found["fire_count"], 1)
        self.assertTrue(found["truncated"])

    def test_active_fires_invalid_bbox(self):
        with self.assertRaises(ValidationError):
            geoint.firms_active_fires((-46.0, -24.0, -47.0, -23.0))
        with self.assertRaises(ValidationError):
            geoint.firms_active_fires((-47.0, -24.0, -46.0))

    def test_active_fires_invalid_sensor(self):
        with self.assertRaises(ValidationError):
            geoint.firms_active_fires(BBOX_SP, sensor="landsat")

    def test_active_fires_invalid_days(self):
        with self.assertRaises(ValidationError):
            geoint.firms_active_fires(BBOX_SP, days=3)

    def test_active_fires_http_500(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 500, b"erro interno")
        )):
            found = geoint.firms_active_fires(BBOX_SP)
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 500)

    def test_fire_map_url(self):
        found = geoint.firms_fire_map_url(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertIn("firms.modaps.eosdis.nasa.gov/map", found["map_url"])


class CopernicusTests(unittest.TestCase):
    STAC = {
        "features": [
            {
                "id": "S2A_20261207",
                "bbox": [-47.0, -24.0, -46.0, -23.0],
                "properties": {
                    "datetime": "2026-12-07T13:00:00Z",
                    "eo:cloud_cover": 5.2,
                    "platform": "Sentinel-2A",
                },
            }
        ]
    }

    def test_browser_url(self):
        found = geoint.copernicus_browser_url(-23.55, -46.63, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertIn("dataspace.copernicus.eu/browser", found["browser_url"])
        self.assertIn("2026-12-07", found["browser_url"])

    def test_browser_url_invalid_lat(self):
        with self.assertRaises(ValidationError):
            geoint.copernicus_browser_url(-100, -46.63)

    def test_stac_search_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, self.STAC)
        )):
            found = geoint.copernicus_stac_search(
                BBOX_SP, "2026-12-01", "2026-12-07"
            )
        self.assertTrue(found["ok"])
        self.assertEqual(found["scene_count"], 1)
        self.assertEqual(found["scenes"][0]["id"], "S2A_20261207")
        self.assertEqual(found["scenes"][0]["cloud_cover"], 5.2)
        self.assertFalse(found["authenticated"])

    def test_stac_search_uses_post_with_json(self):
        seen = {}

        def fetch(url, **options):
            seen["method"] = options.get("method")
            seen["body"] = json.loads(options["body"])
            seen["hosts"] = options.get("allowed_hosts")
            return json_result(url, {"features": []})

        with patch.object(geoint, "FETCH", fetch):
            geoint.copernicus_stac_search(BBOX_SP, "2026-12-01", "2026-12-07")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["body"]["collections"], ["SENTINEL-2"])
        self.assertIn("dataspace.copernicus.eu", seen["hosts"])

    def test_stac_search_token_is_used_when_set(self):
        seen = {}

        def fetch(url, **options):
            seen["auth"] = options.get("headers", {}).get("Authorization")
            return json_result(url, {"features": []})

        with patch.dict(os.environ, {"COPERNICUS_TOKEN": "token-ficticio"}):
            with patch.object(geoint, "FETCH", fetch):
                found = geoint.copernicus_stac_search(
                    BBOX_SP, "2026-12-01", "2026-12-07"
                )
        self.assertTrue(found["authenticated"])
        self.assertEqual(seen["auth"], "Bearer token-ficticio")

    def test_stac_search_rate_limited(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 429, b"", {"Retry-After": "60"})
        )):
            found = geoint.copernicus_stac_search(
                BBOX_SP, "2026-12-01", "2026-12-07"
            )
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["retry_after_seconds"], 60)

    def test_stac_search_invalid_bbox(self):
        with self.assertRaises(ValidationError):
            geoint.copernicus_stac_search("não é bbox", "2026-12-01", "2026-12-07")


class WorldviewTests(unittest.TestCase):
    def test_snapshot_url(self):
        found = geoint.worldview_snapshot_url(-23.55, -46.63, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertIn("worldview.earthdata.nasa.gov", found["viewer_url"])
        self.assertIn("VIIRS_SNPP_CorrectedReflectance_TrueColor", found["viewer_url"])

    def test_snapshot_url_unknown_layer(self):
        with self.assertRaises(ValidationError):
            geoint.worldview_snapshot_url(-23.55, -46.63, "2026-12-07", layer="INEXISTENTE")

    def test_snapshot_info_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(
                url, 200, b"", {"Content-Type": "image/jpeg", "Content-Length": "12345"}
            )
        )):
            found = geoint.worldview_snapshot_info(-23.55, -46.63, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertEqual(found["content_type"], "image/jpeg")
        self.assertEqual(found["content_length"], "12345")
        self.assertIn("wvs.earthdata.nasa.gov", found["snapshot_url"])

    def test_snapshot_info_uses_head(self):
        seen = {}

        def fetch(url, **options):
            seen["method"] = options.get("method")
            return result(url, 200, b"")

        with patch.object(geoint, "FETCH", fetch):
            geoint.worldview_snapshot_info(-23.55, -46.63, "2026-12-07")
        self.assertEqual(seen["method"], "HEAD")

    def test_snapshot_info_404(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 404, b"")
        )):
            found = geoint.worldview_snapshot_info(-23.55, -46.63, "2026-12-07")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 404)
        self.assertIn("snapshot_url", found)

    def test_snapshot_info_bad_date(self):
        with self.assertRaises(ValidationError):
            geoint.worldview_snapshot_info(-23.55, -46.63, "07/12/2026")


class MapillaryTests(unittest.TestCase):
    def test_map_url(self):
        found = geoint.mapillary_map_url(-23.55, -46.63)
        self.assertTrue(found["ok"])
        self.assertIn("mapillary.com/app", found["map_url"])
        self.assertIn("lat=-23.550000", found["map_url"])

    def test_map_url_bad_zoom(self):
        with self.assertRaises(ValidationError):
            geoint.mapillary_map_url(-23.55, -46.63, zoom=25)

    def test_image_page_url(self):
        found = geoint.mapillary_image_page_url("abc123XYZ-_")
        self.assertTrue(found["ok"])
        self.assertIn("pKey=abc123XYZ-_", found["page_url"])

    def test_image_page_url_invalid(self):
        with self.assertRaises(ValidationError):
            geoint.mapillary_image_page_url("id com espaço")

    def test_images_near_without_token(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAPILLARY_TOKEN", None)
            found = geoint.mapillary_images_near(-23.55, -46.63)
        self.assertFalse(found["ok"])
        self.assertTrue(found["needs_key"])
        self.assertIn("MAPILLARY_TOKEN", found["error"])

    def test_images_near_success(self):
        payload = {
            "data": [
                {
                    "id": "img1",
                    "captured_at": 1700000000000,
                    "computed_geometry": {"coordinates": [-46.63, -23.55]},
                    "creator": {"username": "usuario-ficticio"},
                }
            ]
        }
        with patch.dict(os.environ, {"MAPILLARY_TOKEN": "token-ficticio"}):
            with patch.object(geoint, "FETCH", stub_fetch(
                lambda url, **o: json_result(url, payload)
            )):
                found = geoint.mapillary_images_near(-23.55, -46.63)
        self.assertTrue(found["ok"])
        self.assertEqual(found["image_count"], 1)
        self.assertEqual(found["images"][0]["creator"], "usuario-ficticio")
        self.assertEqual(found["images"][0]["latitude"], -23.55)

    def test_images_near_403(self):
        with patch.dict(os.environ, {"MAPILLARY_TOKEN": "token-invalido"}):
            with patch.object(geoint, "FETCH", stub_fetch(
                lambda url, **o: result(url, 403, b"")
            )):
                found = geoint.mapillary_images_near(-23.55, -46.63)
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 403)


class SuncalcTests(unittest.TestCase):
    def test_url_builder(self):
        found = geoint.suncalc_url(-23.55, -46.63, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertIn("suncalc.org", found["url"])
        self.assertIn("2026-12-07", found["url"])

    def test_sun_times_summer_sao_paulo(self):
        # Dezembro é verão no hemisfério sul: dia longo em São Paulo.
        found = geoint.suncalc_sun_times(-23.55, -46.63, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertGreater(found["day_length_minutes"], 12 * 60)
        self.assertLess(found["day_length_minutes"], 15 * 60)
        # Nascer do sol em UTC: entre 07h e 10h; pôr do sol: entre 21h e 23h.
        self.assertTrue(found["sunrise_utc"].startswith("2026-12-07T0"))
        self.assertTrue(found["sunset_utc"].startswith("2026-12-07T2"))
        self.assertLess(found["sunrise_utc"], found["sunset_utc"])

    def test_sun_times_invalid_lat(self):
        with self.assertRaises(ValidationError):
            geoint.suncalc_sun_times(200, -46.63, "2026-12-07")

    def test_sun_times_polar_night(self):
        found = geoint.suncalc_sun_times(78.0, 15.0, "2026-12-07")
        self.assertTrue(found["ok"])
        self.assertTrue(found["polar_night"])
        self.assertEqual(found["day_length_minutes"], 0)

    def test_sun_position_noon(self):
        found = geoint.suncalc_sun_position(-23.55, -46.63, "2026-12-07T15:00:00Z")
        self.assertTrue(found["ok"])
        self.assertTrue(found["above_horizon"])
        self.assertGreater(found["altitude_deg"], 30)
        self.assertGreaterEqual(found["azimuth_deg"], 0)
        self.assertLess(found["azimuth_deg"], 360)

    def test_sun_position_midnight(self):
        found = geoint.suncalc_sun_position(-23.55, -46.63, "2026-12-07T03:00:00Z")
        self.assertTrue(found["ok"])
        self.assertFalse(found["above_horizon"])
        self.assertLess(found["altitude_deg"], 0)

    def test_sun_position_invalid_moment(self):
        with self.assertRaises(ValidationError):
            geoint.suncalc_sun_position(-23.55, -46.63, "ontem ao meio-dia")

    def test_moon_info_full_moon(self):
        # Lua cheia de 2026-12-24 (aprox.): iluminação alta.
        found = geoint.suncalc_moon_info("2026-12-24")
        self.assertTrue(found["ok"])
        self.assertGreater(found["illumination"], 0.9)
        self.assertEqual(found["phase"], "lua cheia")

    def test_moon_info_new_moon(self):
        found = geoint.suncalc_moon_info("2026-12-09")
        self.assertTrue(found["ok"])
        self.assertLess(found["illumination"], 0.1)
        self.assertEqual(found["phase"], "lua nova")

    def test_moon_info_invalid_date(self):
        with self.assertRaises(ValidationError):
            geoint.suncalc_moon_info("dezembro")


class GeohintsTests(unittest.TestCase):
    def test_all_categories(self):
        found = geoint.geohints_tips()
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "geohints")
        self.assertIn("placas", found["categories"])
        self.assertIn("postes", found["categories"])
        self.assertGreaterEqual(len(found["tips"]["placas"]), 2)

    def test_single_category(self):
        found = geoint.geohints_tips("vegetacao")
        self.assertTrue(found["ok"])
        self.assertEqual(found["category"], "vegetacao")
        self.assertTrue(all("hint" in item and "check" in item for item in found["tips"]))

    def test_unknown_category(self):
        with self.assertRaises(ValidationError):
            geoint.geohints_tips("satélites")


class OpenRailwayMapTests(unittest.TestCase):
    OVERPASS = {
        "elements": [
            {
                "type": "node",
                "id": 123,
                "lat": -23.55,
                "lon": -46.63,
                "tags": {
                    "name": "Estação Fictícia",
                    "railway": "station",
                    "operator": "Operadora Fictícia",
                    "network": "Rede Fictícia",
                },
            },
            {"type": "node", "id": 124, "lat": -23.56, "lon": -46.64, "tags": {}},
        ]
    }

    def test_map_url(self):
        found = geoint.openrailwaymap_url(-23.55, -46.63)
        self.assertTrue(found["ok"])
        self.assertIn("openrailwaymap.org", found["map_url"])

    def test_tile_url(self):
        found = geoint.openrailwaymap_tile_url(14, 8192, 8192)
        self.assertTrue(found["ok"])
        self.assertEqual(
            found["tile_url"],
            "https://tiles.openrailwaymap.org/standard/14/8192/8192.png",
        )

    def test_tile_url_out_of_range(self):
        with self.assertRaises(ValidationError):
            geoint.openrailwaymap_tile_url(2, 99, 1)

    def test_stations_near_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, self.OVERPASS)
        )):
            found = geoint.openrailwaymap_stations_near(-23.55, -46.63)
        self.assertTrue(found["ok"])
        self.assertEqual(found["station_count"], 2)
        self.assertEqual(found["stations"][0]["name"], "Estação Fictícia")
        self.assertEqual(found["stations"][0]["operator"], "Operadora Fictícia")
        self.assertIsNone(found["stations"][1]["name"])

    def test_stations_near_uses_overpass_post(self):
        seen = {}

        def fetch(url, **options):
            seen["url"] = url
            seen["method"] = options.get("method")
            seen["body"] = unquote_plus(options["body"].decode())
            return json_result(url, {"elements": []})

        with patch.object(geoint, "FETCH", fetch):
            geoint.openrailwaymap_stations_near(-23.55, -46.63, radius_m=500)
        self.assertIn("overpass-api.de", seen["url"])
        self.assertEqual(seen["method"], "POST")
        self.assertIn("railway=station", seen["body"])

    def test_stations_near_rate_limited(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 429, b"", {"Retry-After": "30"})
        )):
            found = geoint.openrailwaymap_stations_near(-23.55, -46.63)
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["retry_after_seconds"], 30)

    def test_stations_near_invalid_radius(self):
        with self.assertRaises(ValidationError):
            geoint.openrailwaymap_stations_near(-23.55, -46.63, radius_m=0)


class ArquivoPtTests(unittest.TestCase):
    TEXTSEARCH = {
        "totalItems": 2,
        "response_items": [
            {
                "originalURL": "https://exemplo.pt/pagina",
                "tstamp": "20260101120000",
                "date": "2026-01-01",
                "title": "Página Fictícia",
                "mimeType": "text/html",
                "linkToArchive": "https://arquivo.pt/wayback/20260101120000/https://exemplo.pt/pagina",
            }
        ],
    }
    CDX = [
        ["20260101120000", "https://exemplo.pt/pagina", "200", "text/html"],
        ["20260201120000", "https://exemplo.pt/pagina", "200", "text/html"],
    ]

    def test_search_url(self):
        found = geoint.arquivo_search_url("exemplo.pt")
        self.assertTrue(found["ok"])
        self.assertIn("arquivo.pt", found["search_url"])

    def test_search_url_empty(self):
        with self.assertRaises(ValidationError):
            geoint.arquivo_search_url("   ")

    def test_text_search_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, self.TEXTSEARCH)
        )):
            found = geoint.arquivo_text_search("exemplo.pt")
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "arquivo_pt")
        self.assertEqual(found["item_count"], 1)
        self.assertEqual(found["items"][0]["title"], "Página Fictícia")
        self.assertEqual(found["total_items"], 2)

    def test_text_search_invalid_json(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 200, "não é json".encode())
        )):
            found = geoint.arquivo_text_search("exemplo.pt")
        self.assertFalse(found["ok"])

    def test_wayback_lookup_success(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: json_result(url, self.CDX)
        )):
            found = geoint.arquivo_wayback_lookup("https://exemplo.pt/pagina")
        self.assertTrue(found["ok"])
        self.assertEqual(found["capture_count"], 2)
        self.assertEqual(found["captures"][0]["timestamp"], "20260101120000")
        self.assertEqual(found["captures"][0]["status_code"], "200")

    def test_wayback_lookup_invalid_url(self):
        with self.assertRaises(ValidationError):
            geoint.arquivo_wayback_lookup("exemplo.pt/pagina")

    def test_wayback_lookup_rate_limited(self):
        with patch.object(geoint, "FETCH", stub_fetch(
            lambda url, **o: result(url, 429, b"", {"Retry-After": "45"})
        )):
            found = geoint.arquivo_wayback_lookup("https://exemplo.pt/pagina")
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["retry_after_seconds"], 45)


class SourcesCatalogTests(unittest.TestCase):
    def test_sources_has_ten_entries(self):
        self.assertEqual(len(geoint.SOURCES), 10)

    def test_sources_structure(self):
        for key, entry in geoint.SOURCES.items():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_tier", entry)
            self.assertIn("functions", entry)
            self.assertIsInstance(entry["needs_key"], bool)
            self.assertTrue(entry["functions"])

    def test_all_public_functions_listed_in_sources(self):
        listed = set()
        for entry in geoint.SOURCES.values():
            listed.update(entry["functions"])
        public = {
            name for name in geoint.__all__
            if name not in {"FETCH", "SOURCES"}
        }
        self.assertEqual(public, listed)

    def test_all_listed_functions_exist(self):
        for entry in geoint.SOURCES.values():
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(geoint, name)), name)


if __name__ == "__main__":
    unittest.main()
