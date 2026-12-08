"""Testes do módulo GEOINT da expansão *INT (xint_geoint).

Fixtures 100% sintéticas e inventadas, sem rede ao vivo: o FETCH do
módulo é substituído por stubs que devolvem FetchResult.
"""

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_geoint as geoint
from garbage_intel.net import FetchResult, NetworkError

BBOX_SP = (-47.0, -24.0, -46.0, -23.0)
LAT, LON = -22.9, -43.2
TLE = (
    "1 25544U 98067A   26001.50000000  .00016717  00000-0  10270-3 0  9000\n"
    "2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72103474    10"
)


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


def _photon_features():
    return {
        "features": [{
            "geometry": {"type": "Point", "coordinates": [-43.2, -22.9]},
            "properties": {
                "name": "Rio de Janeiro", "osm_id": 1, "osm_type": "N",
                "country": "Brasil", "countrycode": "BR", "state": "Rio de Janeiro",
                "city": "Rio de Janeiro", "postcode": "20000-000",
            },
        }],
    }


def fake_fetch(url, **options):
    """Stub de FETCH: devolve payload sintético conforme o host/caminho."""
    if "photon.komoot.io/api/reverse" in url:
        return json_result(url, _photon_features())
    if "photon.komoot.io/api" in url:
        return json_result(url, _photon_features())
    if "api.bigdatacloud.net" in url:
        return json_result(url, {
            "city": "Rio de Janeiro", "locality": "Rio de Janeiro",
            "principalSubdivision": "Rio de Janeiro", "countryName": "Brasil",
            "countryCode": "BR", "postcode": "20000-000",
            "plusCode": {"globalCode": "589R4R22+22"},
        })
    if "api.opentopodata.org" in url:
        return json_result(url, {
            "status": "OK",
            "results": [{"elevation": 123.4, "location": {"lat": LAT, "lng": LON}}],
        })
    if "api.open-meteo.com/v1/elevation" in url:
        return json_result(url, {"elevation": [120.0]})
    if "api.open-elevation.com" in url:
        return json_result(url, {"results": [{"elevation": 125.0, "latitude": LAT, "longitude": LON}]})
    if "epqs.nationalmap.gov" in url:
        return json_result(url, {
            "value": 1500.0, "units": "Meters", "dataSource": "3DEP 1/3 arc-second",
        })
    if "router.project-osrm.org/route" in url:
        return json_result(url, {
            "code": "Ok",
            "routes": [{
                "distance": 1000.0, "duration": 120.0,
                "geometry": {"type": "LineString", "coordinates": [[-43.2, -22.9], [-43.1, -22.8]]},
                "legs": [{"steps": [{"distance": 1000.0, "duration": 120.0, "name": "Rua A",
                                     "maneuver": {"instruction": "Siga", "type": "turn", "modifier": "left"}}]}],
            }],
        })
    if "router.project-osrm.org/table" in url:
        return json_result(url, {
            "code": "Ok", "durations": [[0, 60], [60, 0]],
            "distances": [[0, 1000], [1000, 0]],
        })
    if "router.project-osrm.org/nearest" in url:
        return json_result(url, {
            "code": "Ok",
            "waypoints": [{"location": [-43.2001, -22.9001], "distance": 5.0, "name": "Rua A"}],
        })
    if "router.project-osrm.org/match" in url:
        return json_result(url, {
            "code": "Ok",
            "matchings": [{"distance": 900.0, "duration": 100.0, "legs": []}],
            "tracepoints": [{"location": [-43.2, -22.9]}, None],
        })
    if "router.project-osrm.org/trip" in url:
        return json_result(url, {
            "code": "Ok",
            "trips": [{"distance": 2000.0, "duration": 200.0, "legs": []}],
            "waypoints": [{"waypoint_index": 0}, {"waypoint_index": 1}],
        })
    if "valhalla1.openstreetmap.de/isochrone" in url:
        return json_result(url, {
            "type": "FeatureCollection",
            "features": [{"type": "Feature", "properties": {"contour": 0, "time": 15},
                          "geometry": {"type": "Polygon", "coordinates": [[[0, 0]]]}}],
        })
    if "valhalla1.openstreetmap.de/route" in url:
        return json_result(url, {
            "trip": {
                "summary": {"length": 10.0, "time": 600},
                "legs": [{}], "shape": "abc",
            },
        })
    if "overpass-api.de/api/augmented_diff" in url:
        return json_result(url, {"action": [{"type": "create"}, {"type": "modify"}]})
    if "overpass-api.de/api/interpreter" in url:
        return json_result(url, {
            "elements": [
                {"type": "node", "id": 1, "lat": LAT, "lon": LON,
                 "tags": {"name": "Praça A", "amenity": "hospital"}},
                {"type": "way", "id": 2, "tags": {"building": "yes", "name": "Prédio B"}},
            ],
        })
    if "air-quality-api.open-meteo.com" in url:
        return json_result(url, {
            "hourly": {"time": ["2026-12-07T00:00"], "pm2_5": [10.0], "us_aqi": [42]},
        })
    if "marine-api.open-meteo.com" in url:
        return json_result(url, {
            "hourly": {"time": ["2026-12-07T00:00"], "wave_height": [1.2]},
        })
    if "flood-api.open-meteo.com" in url:
        return json_result(url, {
            "daily": {"time": ["2026-12-07"], "river_discharge": [100.0]},
        })
    if "api.open-meteo.com/v1/forecast" in url:
        return json_result(url, {
            "hourly": {"time": ["2026-12-07T00:00"], "shortwave_radiation": [500.0]},
        })
    if "power.larc.nasa.gov" in url:
        return json_result(url, {
            "properties": {"parameter": {"T2M": {"20260101": 25.0}}},
        })
    if "api.tidesandcurrents.noaa.gov/api/prod/datagetter" in url:
        return json_result(url, {
            "predictions": [{"t": "2026-01-01 00:00", "v": "1.2", "type": "H"}],
        })
    if "api.tidesandcurrents.noaa.gov/mdapi" in url:
        return json_result(url, {
            "stations": [{"id": "9414290", "name": "San Francisco", "lat": -22.9, "lng": -43.2, "state": "CA"}],
        })
    if "waterservices.usgs.gov" in url:
        return json_result(url, {
            "value": {"timeSeries": [{
                "sourceInfo": {"siteName": "Rio A", "siteCode": [{"value": "12345678"}]},
                "variable": {"variableName": "Discharge"},
                "values": [{"value": [{"value": "10.5", "dateTime": "2026-01-01"}]}],
            }]},
        })
    if "earthquake.usgs.gov/earthquakes/feed" in url:
        return json_result(url, {
            "features": [{
                "id": "us1", "geometry": {"coordinates": [-43.2, -22.9, 10.0]},
                "properties": {"mag": 5.0, "place": "Perto", "time": 1700000000000, "url": "https://x"},
            }],
        })
    if "earthquake.usgs.gov/fdsnws" in url:
        return json_result(url, {
            "features": [{
                "id": "us2", "geometry": {"coordinates": [-43.2, -22.9, 5.0]},
                "properties": {"mag": 4.0, "place": "Perto", "time": 1700000000000, "url": "https://x"},
            }],
        })
    if "www.seismicportal.eu" in url:
        return json_result(url, {
            "features": [{
                "id": "emsc1",
                "properties": {"mag": 4.5, "magtype": "Mw", "flynn_region": "Brasil",
                               "time": "2026-01-01T00:00:00Z", "auth": "EMSC", "depth": 10.0},
            }],
        })
    if "volcano.si.edu" in url and "Volcanoes" in url:
        return json_result(url, {
            "features": [{
                "properties": {"Volcano_Number": 123456, "Volcano_Name": "Vulcão Teste",
                               "Country": "Brasil", "Elevation": 1000,
                               "Primary_Volcano_Type": "Stratovolcano",
                               "Last_Eruption_Year": 2000},
                "geometry": {"coordinates": [-43.2, -22.9]},
            }],
        })
    if "volcano.si.edu" in url:
        return json_result(url, {
            "features": [{
                "properties": {"Volcano_Number": 123456, "Volcano_Name": "Vulcão Teste",
                               "Eruption_Number": 1, "Start_Year": 2000, "VEI": 2},
            }],
        })
    if "eonet.gsfc.nasa.gov/api/v3/events/" in url and "/events" in url:
        return json_result(url, {
            "id": "EONET_1", "title": "Incêndio Teste", "description": "d",
            "categories": [{"id": 8, "title": "Wildfires"}],
            "sources": [{"id": "NASA"}],
            "geometry": [{"date": "2026-01-01T00:00:00Z", "coordinates": [-43.2, -22.9]}],
            "closed": None,
        })
    if "eonet.gsfc.nasa.gov/api/v3/categories" in url:
        return json_result(url, {
            "categories": [{"id": 8, "title": "Wildfires", "description": "d"}],
        })
    if "eonet.gsfc.nasa.gov/api/v3/events" in url:
        return json_result(url, {
            "events": [{
                "id": "EONET_1", "title": "Incêndio Teste", "description": "d",
                "categories": [{"title": "Wildfires"}], "sources": [{"id": "NASA"}],
                "geometry": [{"date": "2026-01-01T00:00:00Z", "coordinates": [-43.2, -22.9]}],
                "closed": None,
            }],
        })
    if "gdacs.org/gdacsapi/api/events/geteventlist" in url:
        return json_result(url, {
            "features": [{
                "properties": {"eventid": 1, "eventtype": "EQ", "name": "Terremoto",
                               "country": "Brasil", "alertlevel": "Green",
                               "severity": "low", "fromdate": "2026-01-01",
                               "todate": "2026-01-02", "url": "https://x"},
            }],
        })
    if "gdacs.org/gdacsapi/api/events/geteventdata" in url:
        return json_result(url, {"properties": {"eventid": 1, "name": "Terremoto"}})
    if "gdacs.org/gdacsapi/api/events/geteventgeometry" in url:
        return json_result(url, {
            "features": [{"type": "Feature", "geometry": {"type": "Polygon", "coordinates": [[[0, 0]]]}}],
        })
    if "dataserver-coids.inpe.br" in url:
        return result(url, 200,
                      "latitude,longitude,data,hora,satelite,estado,municipio,bioma,frp\n"
                      "-22.9,-43.2,2026-01-01,12:00,TERRA,RJ,Rio de Janeiro,Mata Atlântica,10.0\n"
                      "-23.5,-44.0,2026-01-01,13:00,AQUA,SP,São Paulo,Mata Atlântica,5.0\n")
    if "data.humdata.org/api/3/action/package_search" in url:
        return json_result(url, {
            "result": {"results": [{
                "id": "ds1", "name": "dataset-teste", "title": "Dataset Teste",
                "organization": {"title": "OCHA"},
                "resources": [{"id": "r1", "name": "recurso.csv", "format": "CSV", "url": "https://x/r.csv"}],
            }]},
        })
    if "api.reliefweb.int/v1/disasters" in url:
        return json_result(url, {
            "totalCount": 1,
            "data": [{"id": "1", "href": "https://x/1",
                      "fields": {"name": "Enchente", "date": {"created": "2026-01-01"},
                                 "country": [{"name": "Brasil"}], "type": [{"name": "Flood"}],
                                 "status": "current"}}],
        })
    if "api.reliefweb.int/v1/reports" in url:
        return json_result(url, {
            "totalCount": 1,
            "data": [{"id": "2", "href": "https://x/2",
                      "fields": {"title": "Relatório", "date": {"created": "2026-01-01"},
                                 "country": [{"name": "Brasil"}], "type": [{"name": "Report"}]}}],
        })
    if "marineregions.org/rest/getGazetteerRecordsByLatLong" in url:
        return json_result(url, [{
            "MRGID": 1, "gazetteerName": "ZEE Brasil", "placeType": "EEZ",
            "latitude": LAT, "longitude": LON, "status": "standard",
        }])
    if "marineregions.org/rest/getGazetteerRecordsByName" in url:
        return json_result(url, [{
            "MRGID": 2, "gazetteerName": "Mar do Brasil", "placeType": "Sea",
            "latitude": LAT, "longitude": LON,
        }])
    if "api.inaturalist.org" in url:
        return json_result(url, {
            "results": [{
                "id": 1, "observed_on": "2026-01-01",
                "taxon": {"name": "Panthera onca", "preferred_common_name": "Onça"},
                "geojson": {"coordinates": [-43.2, -22.9]},
                "photos": [{"url": "https://x/foto.jpg"}], "uri": "https://x/obs/1",
            }],
        })
    if "api.gbif.org" in url:
        return json_result(url, {
            "count": 1,
            "results": [{"key": 1, "species": "Panthera onca", "scientificName": "Panthera onca",
                         "decimalLatitude": LAT, "decimalLongitude": LON,
                         "eventDate": "2026-01-01", "basisOfRecord": "HUMAN_OBSERVATION",
                         "datasetName": "GBIF"}],
        })
    if "commons.wikimedia.org" in url and "list=geosearch" in url:
        return json_result(url, {
            "query": {"geosearch": [{"pageid": 1, "title": "File:Foto.jpg",
                                     "lat": LAT, "lon": LON, "dist": 10.0}]},
        })
    if "commons.wikimedia.org" in url:
        return json_result(url, {
            "query": {"pages": {"1": {
                "imageinfo": [{"url": "https://x/foto.jpg", "width": 100, "height": 100,
                               "size": 1000, "user": "Autor",
                               "extmetadata": {
                                   "LicenseShortName": {"value": "CC-BY-SA"},
                                   "Artist": {"value": "Autor"},
                                   "GPSLatitude": {"value": "-22.9"},
                                   "GPSLongitude": {"value": "-43.2"},
                               }}],
            }}},
        })
    if "api.open-notify.org/iss-now.json" in url:
        return json_result(url, {
            "message": "success", "timestamp": 1700000000,
            "iss_position": {"latitude": "-22.9", "longitude": "-43.2"},
        })
    if "api.open-notify.org/iss-pass.json" in url:
        return json_result(url, {
            "message": "success",
            "response": [{"risetime": 1700000000, "duration": 600}],
        })
    return result(url, 404, b"")


class FetchTests(unittest.TestCase):
    """Funções com rede (FETCH mockado)."""

    def test_geocode_photon(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_geocode_photon("Rio de Janeiro")
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["city"], "Rio de Janeiro")

    def test_geocode_photon_invalid(self):
        with self.assertRaises(ValidationError):
            geoint.geoint_geocode_photon("")

    def test_reverse_geocode_photon(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_reverse_geocode_photon(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["name"], "Rio de Janeiro")

    def test_geocode_structured_photon(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_geocode_structured_photon(city="Rio de Janeiro")
        self.assertTrue(found["ok"])
        self.assertEqual(found["query"]["city"], "Rio de Janeiro")

    def test_geocode_structured_photon_empty(self):
        with self.assertRaises(ValidationError):
            geoint.geoint_geocode_structured_photon()

    def test_reverse_geocode_bigdatacloud(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_reverse_geocode_bigdatacloud(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["country_code"], "BR")

    def test_elevation_opentopodata(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_elevation_opentopodata(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["elevation_m"], 123.4)

    def test_elevation_opentopodata_bad_dataset(self):
        with self.assertRaises(ValidationError):
            geoint.geoint_elevation_opentopodata(LAT, LON, dataset="inexistente")

    def test_elevation_openmeteo(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_elevation_openmeteo(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["elevation_m"], 120.0)

    def test_elevation_usgs_epqs(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_elevation_usgs_epqs(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["elevation_m"], 1500.0)

    def test_elevation_profile(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_elevation_profile(LAT, LON, -22.8, -43.1, samples=3)
        self.assertTrue(found["ok"])
        self.assertEqual(len(found["profile"]), 3)
        self.assertEqual(found["elevation_min_m"], 123.4)

    def test_elevation_consensus(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_elevation_consensus(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["median_m"], 123.4)
        self.assertEqual(found["sources_used"], 3)

    def test_bathymetry_etopo1(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_bathymetry_etopo1(0.0, -30.0)
        self.assertTrue(found["ok"])
        self.assertEqual(found["dataset"], "etopo1")
        self.assertFalse(found["is_ocean"])

    def test_route_osrm(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_route_osrm([[LAT, LON], [-22.8, -43.1]])
        self.assertTrue(found["ok"])
        self.assertEqual(found["distance_m"], 1000.0)
        self.assertEqual(len(found["steps"]), 1)

    def test_route_osrm_bad_profile(self):
        with self.assertRaises(ValidationError):
            geoint.geoint_route_osrm([[LAT, LON], [-22.8, -43.1]], profile="trem")

    def test_route_osrm_alternatives(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_route_osrm_alternatives([LAT, LON], [-22.8, -43.1])
        self.assertTrue(found["ok"])
        self.assertEqual(found["alternative_count"], 1)

    def test_distance_matrix_osrm(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_distance_matrix_osrm([[LAT, LON], [-22.8, -43.1]])
        self.assertTrue(found["ok"])
        self.assertEqual(found["durations_s"], [[0, 60], [60, 0]])

    def test_nearest_road_osrm(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_nearest_road_osrm(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["name"], "Rua A")

    def test_match_track_osrm(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_match_track_osrm([[LAT, LON], [-22.8, -43.1]])
        self.assertTrue(found["ok"])
        self.assertEqual(found["matched_points"], 1)

    def test_trip_route_osrm(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_trip_route_osrm([[LAT, LON], [-22.8, -43.1]])
        self.assertTrue(found["ok"])
        self.assertEqual(found["visit_order"], [0, 1])

    def test_isochrone_valhalla(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_isochrone_valhalla(LAT, LON, minutes=15)
        self.assertTrue(found["ok"])
        self.assertEqual(found["contour_count"], 1)

    def test_route_valhalla(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_route_valhalla([[LAT, LON], [-22.8, -43.1]])
        self.assertTrue(found["ok"])
        self.assertEqual(found["distance_km"], 10.0)

    def test_admin_boundary_overpass(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_admin_boundary_overpass("Rio de Janeiro")
        self.assertTrue(found["ok"])
        self.assertEqual(found["element_count"], 2)

    def test_overpass_buildings(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_buildings_in_bbox(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertEqual(found["elements"][1]["name"], "Prédio B")

    def test_overpass_roads(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_roads_in_bbox(BBOX_SP, highway="primary")
        self.assertTrue(found["ok"])

    def test_overpass_waterways(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_waterways_in_bbox(BBOX_SP)
        self.assertTrue(found["ok"])

    def test_overpass_amenities(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_amenities_near(LAT, LON, amenity="hospital")
        self.assertTrue(found["ok"])
        self.assertEqual(found["elements"][0]["tags"]["amenity"], "hospital")

    def test_overpass_power(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_power_infrastructure(BBOX_SP)
        self.assertTrue(found["ok"])

    def test_overpass_railways(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_railways_in_bbox(BBOX_SP)
        self.assertTrue(found["ok"])

    def test_overpass_airports(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_airports_near(LAT, LON)
        self.assertTrue(found["ok"])

    def test_overpass_coastline(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_coastline_near(LAT, LON)
        self.assertTrue(found["ok"])

    def test_overpass_historic(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_historic_sites_near(LAT, LON)
        self.assertTrue(found["ok"])

    def test_overpass_change_since(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_overpass_change_since(BBOX_SP, "2026-01-01", "2026-01-31")
        self.assertTrue(found["ok"])
        self.assertEqual(found["counts"], {"create": 1, "modify": 1, "delete": 0})

    def test_route_elevation_profile(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_route_elevation_profile(
                [[LAT, LON], [-22.8, -43.1]], samples=2
            )
        self.assertTrue(found["ok"])
        self.assertEqual(found["elevation_min_m"], 123.4)

    def test_air_quality_openmeteo(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_air_quality_openmeteo(LAT, LON, hours=1)
        self.assertTrue(found["ok"])
        self.assertEqual(found["hourly"]["pm2_5"], [10.0])

    def test_air_quality_history(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_air_quality_history_openmeteo(
                LAT, LON, "2026-01-01", "2026-01-02"
            )
        self.assertTrue(found["ok"])

    def test_marine_forecast(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_marine_forecast_openmeteo(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["hourly"]["wave_height"], [1.2])

    def test_flood_forecast(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_flood_forecast_openmeteo(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["daily"]["river_discharge"], [100.0])

    def test_solar_radiation(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_solar_radiation_openmeteo(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["hourly"]["shortwave_radiation"], [500.0])

    def test_nasa_power_point(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_nasa_power_point(LAT, LON, "2026-01-01", "2026-01-02")
        self.assertTrue(found["ok"])
        self.assertEqual(found["parameters"]["T2M"]["20260101"], 25.0)

    def test_nasa_power_regional(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_nasa_power_regional(BBOX_SP, "2026-01-01", "2026-01-02")
        self.assertTrue(found["ok"])

    def test_tides_noaa(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_tides_noaa("9414290", "2026-01-01", "2026-01-02")
        self.assertTrue(found["ok"])
        self.assertEqual(found["prediction_count"], 1)

    def test_tide_station_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_tide_station_near_noaa(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["stations"][0]["id"], "9414290")

    def test_water_flow_usgs(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_water_flow_usgs(site="12345678")
        self.assertTrue(found["ok"])
        self.assertEqual(found["series"][0]["site_name"], "Rio A")

    def test_water_level_usgs(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_water_level_usgs(bbox=(-100.0, 30.0, -99.0, 31.0))
        self.assertTrue(found["ok"])

    def test_earthquake_usgs_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_earthquake_usgs_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["events"][0]["magnitude"], 4.0)

    def test_earthquake_usgs_feed(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_earthquake_usgs_feed(magnitude="4.5", period="week")
        self.assertTrue(found["ok"])
        self.assertEqual(found["events"][0]["magnitude"], 5.0)

    def test_earthquake_emsc_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_earthquake_emsc_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["events"][0]["agency"], "EMSC")

    def test_volcano_gvp_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_volcano_gvp_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["volcanoes"][0]["name"], "Vulcão Teste")

    def test_volcano_gvp_eruptions(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_volcano_gvp_eruptions(volcano_number="123456")
        self.assertTrue(found["ok"])
        self.assertEqual(found["eruptions"][0]["vei"], 2)

    def test_eonet_events_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_eonet_events_near(LAT, LON, days=365)
        self.assertTrue(found["ok"])
        self.assertEqual(found["event_count"], 1)

    def test_eonet_event_by_id(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_eonet_event_by_id("EONET_1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["geometry_count"], 1)

    def test_eonet_categories(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_eonet_categories()
        self.assertTrue(found["ok"])
        self.assertEqual(found["categories"][0]["title"], "Wildfires")

    def test_gdacs_events(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_gdacs_events(event_type="EQ")
        self.assertTrue(found["ok"])
        self.assertEqual(found["events"][0]["country"], "Brasil")

    def test_gdacs_event_detail(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_gdacs_event_detail("EQ", "1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["properties"]["name"], "Terremoto")

    def test_gdacs_event_geometry(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_gdacs_event_geometry("EQ", "1")
        self.assertTrue(found["ok"])
        self.assertEqual(found["feature_count"], 1)

    def test_inpe_focos_br(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_inpe_focos_br(2026, 1, state="RJ")
        self.assertTrue(found["ok"])
        self.assertEqual(found["focus_count"], 1)

    def test_inpe_focos_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_inpe_focos_near(LAT, LON, 2026, 1, radius_km=50)
        self.assertTrue(found["ok"])
        self.assertEqual(found["focus_count"], 1)
        self.assertEqual(found["foci"][0]["distance_km"], 0.0)

    def test_hdx_dataset_search(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_hdx_dataset_search("enchente", country="bra")
        self.assertTrue(found["ok"])
        self.assertEqual(found["datasets"][0]["name"], "dataset-teste")

    def test_reliefweb_disasters(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_reliefweb_disasters_near("Brasil")
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["title"], "Enchente")

    def test_reliefweb_reports(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_reliefweb_reports_search("enchente")
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["title"], "Relatório")

    def test_marine_regions_at_point(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_marine_regions_at_point(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["records"][0]["place_type"], "EEZ")

    def test_marine_regions_search(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_marine_regions_search("Brasil")
        self.assertTrue(found["ok"])
        self.assertEqual(found["records"][0]["name"], "Mar do Brasil")

    def test_inaturalist_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_inaturalist_observations_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["observations"][0]["taxon_name"], "Panthera onca")

    def test_gbif_near(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_gbif_occurrences_near(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["total_results"], 1)

    def test_commons_geoimages(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_wikimedia_commons_geoimages(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["images"][0]["title"], "File:Foto.jpg")

    def test_commons_image_info(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_wikimedia_commons_image_info("File:Foto.jpg")
        self.assertTrue(found["ok"])
        self.assertEqual(found["license"], "CC-BY-SA")

    def test_iss_position_now(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_iss_position_now()
        self.assertTrue(found["ok"])
        self.assertEqual(found["latitude"], -22.9)

    def test_iss_pass_times(self):
        with patch.object(geoint, "FETCH", fake_fetch):
            found = geoint.geoint_iss_pass_times(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertEqual(found["passes"][0]["duration_s"], 600)

    def test_remote_error_no_exception(self):
        with patch.object(geoint, "FETCH", raising_fetch(NetworkError("timeout"))):
            found = geoint.geoint_geocode_photon("Rio")
        self.assertFalse(found["ok"])
        self.assertIn("falha de rede", found["error"])

    def test_http_404_no_exception(self):
        with patch.object(geoint, "FETCH", lambda url, **o: result(url, 404, b"")):
            found = geoint.geoint_geocode_photon("Rio")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 404)


class UrlBuilderTests(unittest.TestCase):
    """Funções que só montam URLs (sem rede)."""

    def test_gadm_url(self):
        found = geoint.geoint_gadm_boundary_url("BRA", level=1)
        self.assertTrue(found["ok"])
        self.assertIn("gadm41_BRA_1.json", found["download_url"])

    def test_gadm_bad_country(self):
        with self.assertRaises(ValidationError):
            geoint.geoint_gadm_boundary_url("Brasil")

    def test_naturalearth_url(self):
        found = geoint.geoint_naturalearth_dataset_url("countries")
        self.assertTrue(found["ok"])
        self.assertIn("ne_10m_admin_0_countries.zip", found["download_url"])

    def test_openaddresses_url(self):
        found = geoint.geoint_openaddresses_dataset_url("br/sp/sao-paulo")
        self.assertTrue(found["ok"])
        self.assertTrue(found["download_url"].endswith(".zip"))

    def test_geofabrik_url(self):
        found = geoint.geoint_geofabrik_extract_url("south-america/brazil")
        self.assertTrue(found["ok"])
        self.assertIn("download.geofabrik.de", found["download_url"])

    def test_bbbike_url(self):
        found = geoint.geoint_bbbike_extract_url(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertIn("extract.bbbike.org", found["extract_url"])

    def test_overture_url(self):
        found = geoint.geoint_overture_release_url("buildings")
        self.assertTrue(found["ok"])
        self.assertIn("theme=buildings", found["release_url"])

    def test_copernicus_dem_url(self):
        found = geoint.geoint_copernicus_dem_url(LAT, LON)
        self.assertTrue(found["ok"])
        self.assertIn("Copernicus_DSM_COG_10_S23_00_W044_00_DEM", found["tile"])

    def test_emodnet_url(self):
        found = geoint.geoint_emodnet_bathymetry_url(BBOX_SP)
        self.assertTrue(found["ok"])
        self.assertIn("ows.emodnet-bathymetry.eu", found["wms_url"])

    def test_worldcover_url(self):
        found = geoint.geoint_worldcover_url(LAT, LON, year=2021)
        self.assertTrue(found["ok"])
        self.assertIn("ESA_WorldCover_10m_2021", found["tile"])

    def test_night_lights_tile(self):
        found = geoint.geoint_night_lights_black_marble_tile_url(3, 2, 4)
        self.assertTrue(found["ok"])
        self.assertIn("VIIRS_SNPP_DayNightBand_ENCC", found["tile_url"])

    def test_worldpop_url(self):
        found = geoint.geoint_population_worldpop_url("BRA", year=2020)
        self.assertTrue(found["ok"])
        self.assertIn("bra_ppp_2020", found["download_url"])

    def test_ghsl_url(self):
        found = geoint.geoint_population_ghsl_url(year=2020)
        self.assertTrue(found["ok"])
        self.assertIn("GHS_POP_E2020", found["download_url"])

    def test_kontur_url(self):
        found = geoint.geoint_population_kontur_url()
        self.assertTrue(found["ok"])
        self.assertIn("kontur_population", found["download_url"])

    def test_hdx_resource_url(self):
        found = geoint.geoint_hdx_resource_url("dataset-teste", "r1")
        self.assertTrue(found["ok"])
        self.assertIn("data.humdata.org/dataset/dataset-teste", found["download_url"])


class OfflineTests(unittest.TestCase):
    """Funções offline (matemática geoespacial e grades DEM)."""

    def test_slope_aspect(self):
        grid = [[0, 0, 0], [0, 10, 0], [0, 0, 0]]
        found = geoint.geoint_slope_aspect_from_grid(grid, cell_size_m=10.0)
        self.assertTrue(found["ok"])
        self.assertEqual(found["slope_deg"][1][1], 0.0)
        self.assertGreater(found["slope_max_deg"], 0)

    def test_hillshade(self):
        grid = [[0, 0, 0], [0, 10, 0], [0, 0, 0]]
        found = geoint.geoint_hillshade_from_grid(grid)
        self.assertTrue(found["ok"])
        self.assertEqual(len(found["hillshade"]), 3)

    def test_tri(self):
        grid = [[0, 0, 0], [0, 10, 0], [0, 0, 0]]
        found = geoint.geoint_terrain_ruggedness_index(grid)
        self.assertTrue(found["ok"])
        self.assertGreater(found["tri_mean"], 0)

    def test_viewshed(self):
        grid = [[0, 0, 0], [0, 0, 0], [0, 0, 0]]
        found = geoint.geoint_viewshed_simple(grid, row=1, col=1)
        self.assertTrue(found["ok"])
        self.assertEqual(found["visible_cells"], 9)

    def test_line_of_sight_blocked(self):
        grid = [[0, 0, 0], [0, 100, 0], [0, 0, 0]]
        found = geoint.geoint_line_of_sight_check(
            grid, from_row=0, from_col=0, to_row=2, to_col=2
        )
        self.assertTrue(found["ok"])
        self.assertFalse(found["line_of_sight"])
        self.assertIsNotNone(found["blocker"])

    def test_dem_tile_index_srtm(self):
        found = geoint.geoint_dem_tile_index(LAT, LON, dataset="srtm")
        self.assertEqual(found["tile"], "S23W044")
        self.assertEqual(found["file"], "S23W044.hgt")

    def test_point_in_polygon(self):
        square = [[0, 0], [0, 1], [1, 1], [1, 0], [0, 0]]
        self.assertTrue(geoint.geoint_point_in_polygon(0.5, 0.5, square)["inside"])
        self.assertFalse(geoint.geoint_point_in_polygon(2, 2, square)["inside"])

    def test_polygon_area(self):
        square = [[0, 0], [0, 1], [1, 1], [1, 0], [0, 0]]
        found = geoint.geoint_polygon_area(square)
        self.assertAlmostEqual(found["area_km2"], 12363.7, delta=1.0)

    def test_bbox_from_radius(self):
        found = geoint.geoint_bbox_from_radius(0.0, 0.0, 111.195)
        self.assertAlmostEqual(found["bbox"][1], -1.0, places=2)
        self.assertAlmostEqual(found["bbox"][3], 1.0, places=2)

    def test_bearing(self):
        found = geoint.geoint_bearing_between_points(0, 0, 0, 1)
        self.assertEqual(found["bearing_deg"], 90.0)
        self.assertEqual(found["compass"], "E")

    def test_destination(self):
        found = geoint.geoint_destination_point(0, 0, 90, 111.195)
        self.assertAlmostEqual(found["latitude"], 0.0, places=3)
        self.assertAlmostEqual(found["longitude"], 1.0, places=3)

    def test_cross_track(self):
        found = geoint.geoint_cross_track_distance(1, 0.5, 0, 0, 0, 1)
        self.assertAlmostEqual(found["cross_track_km"], 111.195, delta=0.5)
        self.assertEqual(found["side"], "esquerda")

    def test_tile_xyz(self):
        found = geoint.geoint_tile_xyz_from_latlon(LAT, LON, 10)
        self.assertEqual((found["x"], found["y"]), (389, 578))

    def test_latlon_from_tile(self):
        found = geoint.geoint_latlon_from_tile_xyz(0, 0, 0)
        self.assertAlmostEqual(found["latitude"], 85.051129, places=4)
        self.assertEqual(found["longitude"], -180.0)

    def test_tile_bbox(self):
        found = geoint.geoint_tile_bbox(0, 0, 0)
        self.assertEqual(found["bbox"], [-180.0, -85.051129, 180.0, 85.051129])

    def test_tiles_covering_bbox(self):
        found = geoint.geoint_tiles_covering_bbox([0, 0, 1, 1], 2)
        self.assertTrue(found["ok"])
        self.assertGreater(found["tile_count"], 0)

    def test_geohash_neighbors(self):
        found = geoint.geoint_geohash_neighbors("6gkx")
        self.assertEqual(len(found["neighbors"]), 8)
        self.assertNotIn("6gkx", found["neighbors"].values())

    def test_pluscode_roundtrip(self):
        code = geoint.geoint_pluscode_encode(47.36559, 8.524997)["plus_code"]
        self.assertEqual(code, "8FVC9G8F+6X")
        decoded = geoint.geoint_pluscode_decode(code)
        self.assertAlmostEqual(decoded["latitude"], 47.36559, places=3)

    def test_pluscode_eiffel(self):
        code = geoint.geoint_pluscode_encode(48.85826, 2.29448)["plus_code"]
        self.assertEqual(code, "8FW4V75V+8Q")

    def test_maidenhead_roundtrip(self):
        code = geoint.geoint_maidenhead_encode(LAT, LON)["maidenhead"]
        self.assertEqual(code, "GG87jc")
        decoded = geoint.geoint_maidenhead_decode(code)
        self.assertAlmostEqual(decoded["latitude"], LAT, places=1)

    def test_mgrs_roundtrip(self):
        encoded = geoint.geoint_mgrs_encode(LAT, LON)
        decoded = geoint.geoint_mgrs_decode(encoded["mgrs"])
        self.assertAlmostEqual(decoded["latitude"], LAT, places=3)
        self.assertAlmostEqual(decoded["longitude"], LON, places=3)

    def test_mgrs_zurich(self):
        found = geoint.geoint_mgrs_encode(47.36559, 8.524997)
        self.assertEqual(found["utm_zone"], 32)
        self.assertTrue(found["mgrs"].startswith("32T"))

    def test_web_mercator_roundtrip(self):
        merc = geoint.geoint_wgs84_to_web_mercator(LAT, LON)
        back = geoint.geoint_web_mercator_to_wgs84(merc["x_m"], merc["y_m"])
        self.assertAlmostEqual(back["latitude"], LAT, places=4)

    def test_geojson_validate_ok(self):
        found = geoint.geoint_geojson_validate({
            "type": "Point", "coordinates": [-43.2, -22.9],
        })
        self.assertTrue(found["valid"])

    def test_geojson_validate_bad(self):
        found = geoint.geoint_geojson_validate({
            "type": "Polygon",
            "coordinates": [[[0, 0], [1, 0], [1, 1], [0, 0]]],
        })
        self.assertTrue(found["valid"])
        bad = geoint.geoint_geojson_validate({"type": "Point", "coordinates": [200, 100]})
        self.assertFalse(bad["valid"])

    def test_geojson_bbox(self):
        found = geoint.geoint_geojson_bbox({
            "type": "FeatureCollection",
            "features": [
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [0, 0]}, "properties": {}},
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [2, 1]}, "properties": {}},
            ],
        })
        self.assertEqual(found["bbox"], [0, 0, 2, 1])

    def test_geojson_simplify(self):
        line = {"type": "LineString", "coordinates": [[0, 0], [0.0001, 0.0001], [1, 1]]}
        found = geoint.geoint_geojson_simplify(line, tolerance_deg=0.01)
        self.assertEqual(found["points_after"], 2)

    def test_kml_to_geojson(self):
        kml = (
            '<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2">'
            "<Document><Placemark><name>Ponto</name>"
            "<Point><coordinates>-43.2,-22.9,0</coordinates></Point>"
            "</Placemark></Document></kml>"
        )
        found = geoint.geoint_kml_to_geojson(kml)
        self.assertEqual(found["feature_count"], 1)
        self.assertEqual(found["geojson"]["features"][0]["geometry"]["type"], "Point")

    def test_gpx_parse_and_stats(self):
        gpx = (
            '<?xml version="1.0"?><gpx version="1.1">'
            "<trk><trkseg>"
            '<trkpt lat="-22.9" lon="-43.2"><ele>10</ele><time>2026-01-01T00:00:00Z</time></trkpt>'
            '<trkpt lat="-22.8" lon="-43.1"><ele>20</ele><time>2026-01-01T01:00:00Z</time></trkpt>'
            "</trkseg></trk></gpx>"
        )
        parsed = geoint.geoint_gpx_track_parse(gpx)
        self.assertEqual(parsed["point_count"], 2)
        stats = geoint.geoint_gpx_track_stats(gpx)
        self.assertGreater(stats["distance_km"], 10)
        self.assertEqual(stats["elevation_gain_m"], 10.0)
        self.assertEqual(stats["duration_s"], 3600.0)

    def test_track_speed_profile(self):
        gpx = (
            '<?xml version="1.0"?><gpx version="1.1">'
            "<trk><trkseg>"
            '<trkpt lat="-22.9" lon="-43.2"><time>2026-01-01T00:00:00Z</time></trkpt>'
            '<trkpt lat="-22.8" lon="-43.1"><time>2026-01-01T01:00:00Z</time></trkpt>'
            "</trkseg></trk></gpx>"
        )
        found = geoint.geoint_track_speed_profile(gpx)
        self.assertEqual(found["segment_count"], 1)
        self.assertIsNotNone(found["segments"][0]["speed_kmh"])

    def test_track_simplify(self):
        gpx = (
            '<?xml version="1.0"?><gpx version="1.1">'
            "<trk><trkseg>"
            '<trkpt lat="0" lon="0"/>'
            '<trkpt lat="0.0001" lon="0.0001"/>'
            '<trkpt lat="1" lon="1"/>'
            "</trkseg></trk></gpx>"
        )
        found = geoint.geoint_track_simplify(gpx, tolerance_deg=0.01)
        self.assertEqual(found["points_after"], 2)

    def test_closest_point_on_segment(self):
        found = geoint.geoint_closest_point_on_segment(1, 0.5, 0, 0, 0, 1)
        self.assertAlmostEqual(found["closest_latitude"], 0.0, places=4)
        self.assertAlmostEqual(found["closest_longitude"], 0.5, places=4)

    def test_tle_parse(self):
        found = geoint.geoint_tle_parse(TLE)
        self.assertEqual(found["satellite_number"], 25544)
        self.assertAlmostEqual(found["inclination_deg"], 51.6416)

    def test_tle_checksum(self):
        found = geoint.geoint_tle_checksum_validate(TLE)
        self.assertTrue(found["ok"])
        self.assertEqual(len(found["lines"]), 2)

    def test_satellite_footprint(self):
        found = geoint.geoint_satellite_footprint(420.0)
        self.assertTrue(found["ok"])
        self.assertGreater(found["footprint_radius_km"], 2000)

    def test_orbit_propagate(self):
        found = geoint.geoint_orbit_propagate_keplerian(TLE, minutes_ahead=0)
        self.assertTrue(found["ok"])
        self.assertAlmostEqual(found["orbital_period_min"], 91.6, delta=1.0)
        self.assertGreater(found["altitude_km"], 300)

    def test_sources_registry(self):
        self.assertIn("photon", geoint.SOURCES)
        self.assertIn("overpass", geoint.SOURCES)
        self.assertGreaterEqual(len(geoint.SOURCES), 31)
        for key, source in geoint.SOURCES.items():
            self.assertIn("name", source)
            self.assertIn("functions", source)


if __name__ == "__main__":
    unittest.main()
