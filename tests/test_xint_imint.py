"""Testes do módulo IMINT da expansão *INT (xint_imint).

Fixtures 100% sintéticas e inventadas, sem rede ao vivo: o FETCH do
módulo é substituído por stubs que devolvem FetchResult.
"""

import hashlib
import json
import struct
import unittest
import zlib
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_imint as imint
from garbage_intel.net import FetchResult, NetworkError

BBOX_SP = (-47.0, -24.0, -46.0, -23.0)
LAT, LON = -22.9, -43.2


def make_png(width, height, pixels, color_type=2):
    """Monta um PNG RGB/RGBA sintético com zlib (só stdlib)."""
    raw = b""
    for row in pixels:
        raw += b"\x00" + b"".join(bytes(p) for p in row)

    def chunk(chunk_type, data):
        out = struct.pack(">I", len(data)) + chunk_type + data
        return out + struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


PNG_2X2 = make_png(2, 2, [
    [(255, 0, 0), (0, 255, 0)],
    [(0, 0, 255), (255, 255, 255)],
])
PNG_GRAY = make_png(2, 2, [
    [(10, 10, 10), (20, 20, 20)],
    [(200, 200, 200), (250, 250, 250)],
])


def result(url, status, body, headers=None):
    """Monta um FetchResult sintético."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


def json_result(url, payload, status=200, headers=None):
    return result(url, status, json.dumps(payload), headers)


def raising_fetch(exc):
    def fetch(url, **options):
        raise exc
    return fetch


def _stac_features():
    return {
        "features": [{
            "id": "S2A_20260101",
            "collection": "sentinel-2-l2a",
            "bbox": list(BBOX_SP),
            "properties": {
                "datetime": "2026-01-01T00:00:00Z",
                "eo:cloud_cover": 5.0,
                "platform": "sentinel-2a",
                "instruments": ["msi"],
            },
            "assets": {
                "red": {"href": "https://x/red.tif", "type": "image/tiff"},
                "nir": {"href": "https://x/nir.tif", "type": "image/tiff"},
                "visual": {"href": "https://x/visual.jpg", "type": "image/jpeg"},
            },
        }],
    }


def fake_fetch(url, **options):
    """Stub de FETCH: devolve payload sintético conforme o host/caminho."""
    if "earth-search.aws.element84.com" in url:
        return json_result(url, _stac_features())
    if "planetarycomputer.microsoft.com/api/stac/v1/search" in url:
        return json_result(url, _stac_features())
    if "planetarycomputer.microsoft.com/api/stac/v1/collections" in url:
        return json_result(url, {
            "collections": [{"id": "sentinel-2-l2a", "title": "Sentinel-2",
                             "description": "d"}],
        })
    if "landsatlook.usgs.gov" in url:
        return json_result(url, _stac_features())
    if "cmr.earthdata.nasa.gov" in url:
        return json_result(url, {
            "feed": {"entry": [{
                "id": "G1", "title": "Granule 1",
                "time_start": "2026-01-01T00:00:00Z",
                "time_end": "2026-01-01T01:00:00Z",
                "dataset_id": "Landsat",
                "links": [{"href": "https://x/granule.h5"}],
            }]},
        })
    if "data.inpe.br/bdc" in url:
        return json_result(url, _stac_features())
    if "api.imagery.hotosm.org" in url:
        return json_result(url, _stac_features())
    if "open-data.umbra.space" in url:
        return json_result(url, _stac_features())
    if "iceye-open-data-catalog" in url:
        return json_result(url, {
            "links": [
                {"rel": "item", "title": "ICEYE cena 1", "href": "https://x/scene1.json"},
                {"rel": "self", "href": "https://x/catalog.json"},
            ],
        })
    if "maxar-opendata.s3.amazonaws.com/events/catalog.json" in url:
        return json_result(url, {
            "links": [
                {"rel": "child", "title": "evento-enchente-2026", "href": "https://x/evento/catalog.json"},
                {"rel": "child", "title": "evento-terremoto-2026", "href": "https://x/evento2/catalog.json"},
            ],
        })
    if "maxar-opendata.s3.amazonaws.com/events/" in url:
        return json_result(url, {
            "links": [
                {"rel": "item", "title": "tile-1", "href": "https://x/tile1.json"},
                {"rel": "item", "title": "footprint.geojson", "href": "https://x/footprint.geojson"},
            ],
        })
    if "gibs.earthdata.nasa.gov/wmts" in url and "GetCapabilities" in url:
        xml = (
            '<?xml version="1.0"?><Capabilities>'
            "<Contents><Layer><Identifier>VIIRS_SNPP_CorrectedReflectance_TrueColor</Identifier>"
            "<Title>VIIRS True Color</Title></Layer>"
            "<Layer><Identifier>MODIS_Terra_CorrectedReflectance_TrueColor</Identifier>"
            "<Title>MODIS Terra</Title></Layer></Contents></Capabilities>"
        )
        return result(url, 200, xml)
    if "gibs.earthdata.nasa.gov/wms" in url and "DescribeDomains" in url:
        xml = (
            '<?xml version="1.0"?><DescribeDomains>'
            "<Domains><Domain><TimeDomain>"
            "<TimePosition>2026-01-01</TimePosition>"
            "<TimePosition>2026-01-02</TimePosition>"
            "</TimeDomain></Domain></Domains></DescribeDomains>"
        )
        return result(url, 200, xml)
    if "api.kartaview.org/2.0/photo/list/nearby" in url:
        return json_result(url, {
            "result": {"data": [{
                "id": "kv1", "sequenceId": "seq1", "lat": LAT, "lng": LON,
                "heading": 90, "capturedAt": "2026-01-01",
                "thumbUrl": "https://x/thumb.jpg", "imageUrl": "https://x/img.jpg",
            }]},
        })
    if "api.kartaview.org/2.0/photo/" in url and "/details/" in url:
        return json_result(url, {
            "result": {"data": {
                "id": "kv1", "sequenceId": "seq1", "lat": LAT, "lng": LON,
                "heading": 90, "capturedAt": "2026-01-01",
                "thumbUrl": "https://x/thumb.jpg", "imageUrl": "https://x/img.jpg",
            }},
        })
    if "api.kartaview.org/2.0/sequence/" in url:
        return json_result(url, {
            "result": {"data": [{
                "id": "kv1", "sequenceId": "seq1", "lat": LAT, "lng": LON,
                "heading": 90, "capturedAt": "2026-01-01",
            }]},
        })
    if "api.panoramax.xyz/api/search" in url:
        return json_result(url, {
            "features": [{
                "id": "px1",
                "properties": {"datetime": "2026-01-01T00:00:00Z",
                               "pers:heading": 45, "panoramax:sequence": "s1"},
                "geometry": {"type": "Point", "coordinates": [LON, LAT]},
                "assets": {"thumb": {"href": "https://x/thumb.jpg"}},
            }],
        })
    if "api.panoramax.xyz/api/pictures/" in url:
        return json_result(url, {
            "id": "px1", "datetime": "2026-01-01T00:00:00Z",
            "geometry": {"type": "Point", "coordinates": [LON, LAT]},
            "heading": 45, "sequence": "s1", "license": "CC-BY-SA", "author": "Autor",
        })
    if "api.panoramax.xyz/api/instances" in url:
        return json_result(url, [
            {"id": "panoramax-fr", "name": "Panoramax FR", "url": "https://x"},
        ])
    return result(url, 404, b"")


class StacTests(unittest.TestCase):
    """Busca de cenas STAC (FETCH mockado)."""

    def test_earth_search_sentinel2(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_earth_search_sentinel2(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["scenes"][0]["id"], "S2A_20260101")
        self.assertEqual(found["scenes"][0]["cloud_cover"], 5.0)

    def test_earth_search_landsat(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_earth_search_landsat(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["collections"], ["landsat-c2-l2"])

    def test_earth_search_sentinel1(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_earth_search_sentinel1(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_earthsearch_stac_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_earthsearch_stac_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["scene_count"], 1)

    def test_planetary_computer_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_planetary_computer_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_planetary_stac_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_planetary_stac_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_planetary_stac_collections(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_planetary_stac_collections()
        self.assertTrue(found["ok"])
        self.assertEqual(found["collections"][0]["id"], "sentinel-2-l2a")

    def test_landsatlook_stac_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_landsatlook_stac_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_nasa_cmr_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_nasa_cmr_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["granules"][0]["id"], "G1")

    def test_cbers_bdc_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_cbers_bdc_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_cbers_bdc_bad_collection(self):
        with self.assertRaises(ValidationError):
            imint.imint_cbers_bdc_search(BBOX_SP, "2026-01-01", "2026-01-31", collection="LANDSAT")

    def test_openaerialmap_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_openaerialmap_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_umbra_open_data_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_umbra_open_data_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])

    def test_iceye_open_data_search(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_iceye_open_data_search(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["scenes"][0]["title"], "ICEYE cena 1")

    def test_maxar_events(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_maxar_open_data_events()
        self.assertTrue(found["ok"])
        self.assertEqual(found["event_count"], 2)

    def test_maxar_items(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_maxar_open_data_items("evento-enchente-2026")
        self.assertTrue(found["ok"])
        self.assertEqual(found["item_count"], 2)

    def test_maxar_footprints(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_maxar_open_data_footprints("evento-enchente-2026")
        self.assertTrue(found["ok"])
        self.assertEqual(found["footprint_count"], 1)

    def test_stac_item_assets(self):
        item = _stac_features()["features"][0]
        found = imint.imint_stac_item_assets(item)
        self.assertTrue(found["ok"])
        self.assertEqual(found["asset_count"], 3)
        self.assertEqual(found["assets"]["red"]["href"], "https://x/red.tif")

    def test_stac_best_scene(self):
        scenes = [
            {"id": "a", "cloud_cover": 30.0, "datetime": "2026-01-02"},
            {"id": "b", "cloud_cover": 5.0, "datetime": "2026-01-01"},
        ]
        found = imint.imint_stac_best_scene(scenes)
        self.assertEqual(found["best"]["id"], "b")

    def test_remote_error_no_exception(self):
        with patch.object(imint, "FETCH", raising_fetch(NetworkError("timeout"))):
            found = imint.imint_earth_search_sentinel2(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertFalse(found["ok"])
        self.assertIn("falha de rede", found["error"])

    def test_http_404_no_exception(self):
        with patch.object(imint, "FETCH", lambda url, **o: result(url, 404, b"")):
            found = imint.imint_earth_search_sentinel2(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 404)


class GibsEsriAwsTests(unittest.TestCase):
    """GIBS, Esri, OAM, AWS e EarthExplorer."""

    def test_gibs_tile_url(self):
        found = imint.imint_gibs_tile_url(
            "VIIRS_SNPP_CorrectedReflectance_TrueColor", "2026-01-01", 3, 2, 4
        )
        self.assertTrue(found["ok"])
        self.assertIn("gibs.earthdata.nasa.gov/wmts", found["tile_url"])

    def test_gibs_layers_list(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_gibs_layers_list()
        self.assertTrue(found["ok"])
        self.assertEqual(found["layer_count"], 2)

    def test_gibs_wms_snapshot_url(self):
        found = imint.imint_gibs_wms_snapshot_url(
            "VIIRS_SNPP_CorrectedReflectance_TrueColor", "2026-01-01", BBOX_SP
        )
        self.assertTrue(found["ok"])
        self.assertIn("GetMap", found["snapshot_url"])

    def test_gibs_layer_dates(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_gibs_layer_dates("VIIRS_SNPP_CorrectedReflectance_TrueColor")
        self.assertTrue(found["ok"])
        self.assertEqual(found["first_date"], "2026-01-01")
        self.assertEqual(found["last_date"], "2026-01-02")

    def test_esri_imagery_tile_url(self):
        found = imint.imint_esri_imagery_tile_url(10, 389, 578)
        self.assertTrue(found["ok"])
        self.assertIn("services.arcgisonline.com", found["tile_url"])

    def test_esri_wayback_tile_url(self):
        found = imint.imint_esri_wayback_tile_url("12345", 10, 389, 578)
        self.assertTrue(found["ok"])
        self.assertIn("/12345/10/", found["tile_url"])

    def test_esri_wayback_app_url(self):
        found = imint.imint_esri_wayback_app_url(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertIn("livingatlas.arcgis.com/wayback", found["app_url"])

    def test_openaerialmap_tile_url(self):
        found = imint.imint_openaerialmap_tile_url(10, 389, 578)
        self.assertTrue(found["ok"])
        self.assertIn("tiles.openaerialmap.org", found["tile_url"])

    def test_landsat_aws_scene_url(self):
        found = imint.imint_landsat_aws_scene_url(
            "LC08_L1TP_217074_20260101_20260101_02_T1", band="B4"
        )
        self.assertTrue(found["ok"])
        self.assertIn("landsat-pds.s3.amazonaws.com", found["scene_url"])
        self.assertEqual(found["path"], "217")

    def test_sentinel2_aws_tile_url(self):
        found = imint.imint_sentinel2_aws_tile_url("33TUG", "2026-01-01", band="B04")
        self.assertTrue(found["ok"])
        self.assertIn("sentinel-s2-l2a.s3.amazonaws.com/tiles/33/T/UG/2026/1/1/0/B04.jp2",
                      found["tile_url"])

    def test_usgs_earthexplorer_url(self):
        found = imint.imint_usgs_earthexplorer_url(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertIn("earthexplorer.usgs.gov", found["search_url"])


class ImageTests(unittest.TestCase):
    """PNG, índices espectrais e estatísticas de imagem (offline)."""

    def test_png_pixels_read(self):
        found = imint.imint_png_pixels_read(PNG_2X2)
        self.assertTrue(found["ok"])
        self.assertEqual(found["width"], 2)
        self.assertEqual(found["pixels"][0][0], (255, 0, 0))

    def test_png_invalid(self):
        with self.assertRaises(ValidationError):
            imint.imint_png_pixels_read(b"nao-e-png")

    def test_ndvi(self):
        found = imint.imint_ndvi_from_bands([0.1, 0.2], [0.6, 0.8])
        self.assertEqual(found["values"], [0.7143, 0.6])
        self.assertAlmostEqual(found["mean"], 0.6571, places=3)

    def test_ndwi(self):
        found = imint.imint_ndwi_from_bands([0.3], [0.1])
        self.assertEqual(found["values"], [0.5])

    def test_nbr(self):
        found = imint.imint_nbr_from_bands([0.6], [0.2])
        self.assertEqual(found["values"], [0.5])

    def test_ndbi(self):
        found = imint.imint_ndbi_from_bands([0.6], [0.2])
        self.assertEqual(found["values"], [0.5])

    def test_evi(self):
        found = imint.imint_evi_from_bands([0.05], [0.1], [0.6])
        self.assertTrue(found["ok"])
        self.assertGreater(found["values"][0], 0)

    def test_savi(self):
        found = imint.imint_savi_from_bands([0.1], [0.6])
        self.assertTrue(found["ok"])
        self.assertGreater(found["values"][0], 0)

    def test_ndsi(self):
        found = imint.imint_ndsi_from_bands([0.4], [0.1])
        self.assertEqual(found["values"], [0.6])

    def test_bands_mismatch(self):
        with self.assertRaises(ValidationError):
            imint.imint_ndvi_from_bands([0.1, 0.2], [0.6])

    def test_change_detect_grids(self):
        before = [[0.8, 0.8], [0.8, 0.8]]
        after = [[0.8, 0.4], [0.8, 0.8]]
        found = imint.imint_change_detect_grids(before, after, threshold=0.1)
        self.assertEqual(found["changed_pixels"], 1)
        self.assertEqual(found["changed_fraction"], 0.25)

    def test_change_map_stats(self):
        found = imint.imint_change_map_stats([[0.5, -0.2], [0.0, 0.1]])
        self.assertEqual(found["gain_pixels"], 2)
        self.assertEqual(found["loss_pixels"], 1)
        self.assertEqual(found["dominant_direction"], "ganho")

    def test_cloud_fraction(self):
        found = imint.imint_cloud_fraction_estimate(PNG_GRAY, threshold=200)
        self.assertEqual(found["cloud_fraction"], 0.5)

    def test_image_histogram(self):
        found = imint.imint_image_histogram(PNG_2X2)
        self.assertEqual(found["histogram"]["r"][255], 2)
        self.assertEqual(found["pixel_count"], 4)

    def test_image_sharpness(self):
        found = imint.imint_image_sharpness_estimate(PNG_2X2)
        self.assertTrue(found["ok"])
        self.assertGreaterEqual(found["sharpness"], 0)

    def test_image_brightness_stats(self):
        found = imint.imint_image_brightness_stats(PNG_2X2)
        self.assertEqual(found["mean"], 127.5)
        self.assertEqual(found["min"], 85.0)
        self.assertEqual(found["max"], 255.0)

    def test_water_mask(self):
        found = imint.imint_water_mask_from_ndwi([[0.5, -0.2], [0.1, -0.5]])
        self.assertEqual(found["water_pixels"], 2)
        self.assertEqual(found["water_fraction"], 0.5)

    def test_burn_scar_mask(self):
        found = imint.imint_burn_scar_mask_from_nbr(
            [[0.8, 0.8], [0.8, 0.8]], [[0.2, 0.8], [0.8, 0.8]]
        )
        self.assertEqual(found["burned_pixels"], 1)
        self.assertEqual(found["severity_pixels"]["moderada"], 1)

    def test_grid_zonal_stats(self):
        grid = [[1, 2], [3, 4]]
        zones = [{"name": "a", "cells": [[0, 0], [0, 1]]}]
        found = imint.imint_grid_zonal_stats(grid, zones)
        self.assertEqual(found["zones"][0]["mean"], 1.5)

    def test_tile_mosaic_grid(self):
        found = imint.imint_tile_mosaic_grid([0, 0, 1, 1], 2)
        self.assertTrue(found["ok"])
        self.assertGreater(found["tile_count"], 0)
        self.assertEqual(found["z"], 2)

    def test_footprint_overlap(self):
        found = imint.imint_scene_footprint_overlap(
            [[0, 0], [1, 0], [1, 1], [0, 1]],
            [[0.5, 0], [1.5, 0], [1.5, 1], [0.5, 1]],
        )
        self.assertAlmostEqual(found["iou"], 1 / 3, places=3)

    def test_footprint_no_overlap(self):
        found = imint.imint_scene_footprint_overlap(
            [[0, 0], [1, 0], [1, 1], [0, 1]],
            [[2, 2], [3, 2], [3, 3], [2, 3]],
        )
        self.assertEqual(found["iou"], 0.0)

    def test_before_after_pair(self):
        scenes = [
            {"id": "antes", "datetime": "2026-01-01T00:00:00Z"},
            {"id": "depois", "datetime": "2026-01-20T00:00:00Z"},
            {"id": "longe", "datetime": "2026-06-01T00:00:00Z"},
        ]
        found = imint.imint_before_after_pair(scenes, "2026-01-10")
        self.assertTrue(found["has_pair"])
        self.assertEqual(found["before"]["id"], "antes")
        self.assertEqual(found["after"]["id"], "depois")

    def test_sentinel2_band_index(self):
        found = imint.imint_sentinel2_band_index("B04")
        self.assertEqual(found["asset"], "red")
        self.assertEqual(found["resolution_m"], 10)
        with self.assertRaises(ValidationError):
            imint.imint_sentinel2_band_index("B99")


class StreetLevelTests(unittest.TestCase):
    """KartaView, Panoramax e foto de rua."""

    def test_kartaview_photos_near(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_kartaview_photos_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["photos"][0]["id"], "kv1")

    def test_kartaview_photo_by_id(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_kartaview_photo_by_id("kv1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["sequence_id"], "seq1")

    def test_kartaview_sequence_photos(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_kartaview_sequence_photos("seq1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["photo_count"], 1)

    def test_kartaview_coverage_tile_url(self):
        found = imint.imint_kartaview_coverage_tile_url(10, 389, 578)
        self.assertTrue(found["ok"])
        self.assertIn("tiles.kartaview.org", found["tile_url"])

    def test_panoramax_photos_near(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_panoramax_photos_near(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertEqual(found["photos"][0]["id"], "px1")

    def test_panoramax_photo_by_id(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_panoramax_photo_by_id("px1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["license"], "CC-BY-SA")

    def test_panoramax_instances_list(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_panoramax_instances_list()
        self.assertTrue(found["ok"])
        self.assertEqual(found["instances"][0]["id"], "panoramax-fr")

    def test_streetlevel_coverage_compare(self):
        with patch.object(imint, "FETCH", fake_fetch):
            found = imint.imint_streetlevel_coverage_compare(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertEqual(found["best_sample"], "kartaview")
        self.assertFalse(found["coverage"]["mapillary"]["available"])

    def test_photo_heading_check(self):
        found = imint.imint_photo_heading_check(90, 100)
        self.assertTrue(found["matches"])
        self.assertEqual(found["difference_deg"], 10.0)
        found2 = imint.imint_photo_heading_check(90, 200)
        self.assertFalse(found2["matches"])

    def test_photo_shadow_length(self):
        found = imint.imint_photo_shadow_length_estimate(10.0, sun_elevation_deg=45.0)
        self.assertAlmostEqual(found["estimated_height_m"], 10.0, places=1)

    def test_photo_shadow_from_sun_position(self):
        found = imint.imint_photo_shadow_length_estimate(
            10.0, lat=0.0, lon=0.0, moment="2026-03-20T12:00:00Z"
        )
        self.assertTrue(found["ok"])
        self.assertGreater(found["sun_elevation_deg"], 80)


class TimeseriesTests(unittest.TestCase):
    """Séries temporais e sinais de mudança."""

    def test_timeseries_ndvi(self):
        scenes = [
            {"date": "2026-01-01", "red_mean": 0.1, "nir_mean": 0.6, "id": "a"},
            {"date": "2026-02-01", "red_mean": 0.2, "nir_mean": 0.5, "id": "b"},
        ]
        found = imint.imint_timeseries_ndvi(scenes)
        self.assertEqual(found["scene_count"], 2)
        self.assertLess(found["trend_per_day"], 0)

    def test_deforestation_signal(self):
        series = [
            {"date": "2026-01-01", "ndvi_mean": 0.8, "nbr_mean": 0.7},
            {"date": "2026-02-01", "ndvi_mean": 0.5, "nbr_mean": 0.4},
            {"date": "2026-03-01", "ndvi_mean": 0.45, "nbr_mean": 0.35},
        ]
        found = imint.imint_deforestation_signal(series)
        self.assertTrue(found["deforestation_signal"])
        self.assertEqual(found["nbr_drop"], 0.35)

    def test_deforestation_no_signal(self):
        series = [
            {"date": "2026-01-01", "ndvi_mean": 0.8},
            {"date": "2026-02-01", "ndvi_mean": 0.79},
        ]
        found = imint.imint_deforestation_signal(series)
        self.assertFalse(found["deforestation_signal"])

    def test_fire_scar_detect(self):
        found = imint.imint_fire_scar_detect(
            [[0.8, 0.8]], [[0.2, 0.8]], foci=[{"lat": LAT, "lon": LON}]
        )
        self.assertTrue(found["fire_scar_detected"])
        self.assertEqual(found["foci_count"], 1)

    def test_flood_extent_estimate(self):
        found = imint.imint_flood_extent_estimate(
            [[-0.2, -0.2], [-0.2, -0.2]],
            [[0.5, -0.2], [-0.2, -0.2]],
            cell_area_km2=0.01,
        )
        self.assertEqual(found["new_water_pixels"], 1)
        self.assertEqual(found["flood_area_km2"], 0.01)

    def test_urban_growth_signal(self):
        series = [
            {"date": "2020-01-01", "ndbi_mean": 0.1},
            {"date": "2026-01-01", "ndbi_mean": 0.4},
        ]
        found = imint.imint_urban_growth_signal(series)
        self.assertTrue(found["urban_growth_signal"])
        self.assertGreater(found["trend_per_year"], 0)

    def test_coastline_change_estimate(self):
        found = imint.imint_coastline_change_estimate(
            [[1, 0], [0, 0]], [[1, 1], [0, 0]], cell_area_km2=0.01
        )
        self.assertEqual(found["water_gain_pixels"], 1)
        self.assertEqual(found["net_change_km2"], 0.01)

    def test_snow_cover_estimate(self):
        found = imint.imint_snow_cover_estimate([[0.5, 0.1], [0.6, 0.2]])
        self.assertEqual(found["snow_fraction"], 0.5)
        self.assertEqual(found["snow_cover_percent"], 50.0)

    def test_sources_registry(self):
        self.assertIn("earth_search", imint.SOURCES)
        self.assertIn("kartaview", imint.SOURCES)
        self.assertGreaterEqual(len(imint.SOURCES), 16)
        for key, source in imint.SOURCES.items():
            self.assertIn("name", source)
            self.assertIn("functions", source)


if __name__ == "__main__":
    unittest.main()
