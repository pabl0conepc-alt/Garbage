"""Testes de garbage_intel/modules/xint_masint.py (MASINT).

FETCH mockado; fixtures sintéticas; sem rede ao vivo.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import unittest
import zipfile
from datetime import datetime, timezone

from garbage_intel import errors as _errors
from garbage_intel.modules import xint_masint as m
from garbage_intel.net import FetchResult, NetworkError

_MockNetworkError = NetworkError
ValidationError = _errors.ValidationError


class _StubFetch:
    """Fetch que devolve fixtures por trecho da URL."""

    def __init__(self, mapping: dict[str, bytes | str]):
        self.mapping = mapping

    def __call__(self, url, **kwargs):
        for agulha, corpo in self.mapping.items():
            if agulha in url:
                if isinstance(corpo, str):
                    corpo = corpo.encode("utf-8")
                return FetchResult(
                    url, url, 200, {}, corpo,
                    hashlib.sha256(corpo).hexdigest(), "192.0.2.1", 1, [],
                )
        return FetchResult(
            url, url, 404, {}, b"{}",
            hashlib.sha256(b"{}").hexdigest(), "192.0.2.1", 1, [],
        )


class _ErrorFetch:
    """Fetch que simula falha de rede."""

    def __call__(self, url, **kwargs):
        raise _MockNetworkError("rede indisponível (teste)")


class _BaseTest(unittest.TestCase):
    def setUp(self):
        self._fetch_original = m.FETCH

    def tearDown(self):
        m.FETCH = self._fetch_original

    def stub(self, mapping):
        m.FETCH = _StubFetch(mapping)


def _geojson(*features):
    return json.dumps({"type": "FeatureCollection", "features": list(features)})


def _quake(feature_id, mag, lat, lon, tempo_ms, lugar="Perto de Teste"):
    return {
        "type": "Feature",
        "id": feature_id,
        "properties": {"mag": mag, "place": lugar, "time": tempo_ms,
                       "felt": 5, "alert": "green", "tsunami": 0,
                       "cdi": 4.0, "mmi": 5.0, "status": "reviewed",
                       "type": "earthquake", "sources": "us",
                       "url": "https://example.com/" + feature_id},
        "geometry": {"type": "Point", "coordinates": [lon, lat, 10.0]},
    }


_TEMPO_MS = 1794000000000  # 2026-12-07 ~03:20 UTC


class TestSismico(_BaseTest):
    def test_recent_earthquakes_region(self):
        self.stub({"earthquake.usgs.gov": _geojson(
            _quake("us1", 5.2, -22.9, -43.2, _TEMPO_MS),
            _quake("us2", 4.1, -23.5, -46.6, _TEMPO_MS))})
        res = m.masint_recent_earthquakes_region(-22.9, -43.2, raio_km=500, mag_min=4.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["eventos"][0]["id"], "us1")
        self.assertEqual(res["eventos"][0]["magnitude"], 5.2)

    def test_earthquake_by_id(self):
        detalhe = _quake("us1", 6.5, -22.9, -43.2, _TEMPO_MS)
        detalhe["properties"]["products"] = {
            "shakemap": [{"contents": {"download/shakemap.json": {"url": "https://example.com/shake.json"}}}],
            "pager": [{"contents": {"pager.json": {"url": "https://example.com/pager.json"}}}],
        }
        self.stub({"earthquake.usgs.gov": json.dumps(detalhe)})
        res = m.masint_earthquake_by_id("us1")
        self.assertTrue(res["ok"])
        self.assertEqual(res["evento"]["magnitude"], 6.5)
        self.assertIn("shakemap", res["evento"]["produtos"])
        self.assertIn("pager", res["evento"]["produtos"])

    def test_earthquake_search_window(self):
        self.stub({"earthquake.usgs.gov": _geojson(
            _quake("us1", 5.0, -22.9, -43.2, _TEMPO_MS))})
        res = m.masint_earthquake_search_window("2026-12-01", "2026-12-07", mag_min=4.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)

    def test_earthquake_count_window(self):
        self.stub({"earthquake.usgs.gov": "42"})
        res = m.masint_earthquake_count_window("2026-12-01", "2026-12-07", mag_min=5.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 42)

    def test_earthquake_nearest_place(self):
        self.stub({"earthquake.usgs.gov": _geojson(
            _quake("us1", 5.0, -22.9, -43.2, _TEMPO_MS, "A 10 km de São Gonçalo"),
            _quake("us2", 5.0, 0.0, 0.0, _TEMPO_MS, "Longe"))})
        res = m.masint_earthquake_nearest_place(-22.9, -43.2, mag_min=4.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["evento"]["id"], "us1")

    def test_earthquake_significant_list(self):
        self.stub({"earthquake.usgs.gov": _geojson(
            _quake("us1", 7.1, -22.9, -43.2, _TEMPO_MS))})
        res = m.masint_earthquake_significant_list(periodo="month")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)

    def test_earthquake_significant_list_periodo_invalido(self):
        with self.assertRaises(ValidationError):
            m.masint_earthquake_significant_list(periodo="ano")

    def test_earthquake_shakemap_summary(self):
        detalhe = _quake("us1", 6.5, -22.9, -43.2, _TEMPO_MS)
        detalhe["properties"]["products"] = {
            "shakemap": [{"contents": {"download/shakemap.json": {"url": "https://example.com/shake.json"}}}]}
        self.stub({"earthquake.usgs.gov": json.dumps(detalhe)})
        res = m.masint_earthquake_shakemap_summary("us1")
        self.assertTrue(res["ok"])
        self.assertTrue(res["shakemap_disponivel"])
        self.assertEqual(res["urls_shakemap"]["download/shakemap.json"],
                         "https://example.com/shake.json")

    def test_earthquake_compare_sources(self):
        self.stub({
            "earthquake.usgs.gov": _geojson(_quake("us1", 6.5, -22.9, -43.2, _TEMPO_MS)),
            "seismicportal.eu": _geojson(_quake("em1", 6.4, -22.9, -43.2, _TEMPO_MS)),
        })
        res = m.masint_earthquake_compare_sources(-22.9, -43.2, "2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["pares"][0]["delta_magnitude"], 0.1)
        self.assertFalse(res["pares"][0]["divergente"])

    def test_earthquake_aftershock_window(self):
        detalhe = _quake("us1", 6.0, -22.9, -43.2, _TEMPO_MS)
        detalhe["properties"]["products"] = {}
        self.stub({
            "detail/us1.geojson": json.dumps(detalhe),
            "earthquake.usgs.gov": _geojson(
                _quake("a1", 5.5, -22.9, -43.2, _TEMPO_MS),
                _quake("a2", 4.5, -23.0, -43.3, _TEMPO_MS)),
        })
        res = m.masint_earthquake_aftershock_window("us1", raio_km=100, dias=30)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["replicas"][0]["id"], "a1")
        self.assertEqual(res["principal"]["id"], "us1")

    def test_seismic_station_inventory(self):
        texto = (
            "# Network | Station | Latitude | Longitude | Elevation | Site Name | StartTime | EndTime\n"
            "IU|ANMO|34.9459|-106.4572|1850.0|Albuquerque, New Mexico, USA|1988-08-23T00:00:00|2599-12-31T23:59:59\n"
            "IU|COLA|64.8736|-147.8616|202.0|College Outpost, Alaska, USA|2004-01-01T00:00:00|2599-12-31T23:59:59\n"
        )
        self.stub({"service.iris.edu": texto})
        res = m.masint_seismic_station_inventory(rede="IU")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["estacoes"][0]["codigo"], "ANMO")

    def test_lat_invalida(self):
        with self.assertRaises(ValidationError):
            m.masint_recent_earthquakes_region(100.0, -43.2, raio_km=500)

    def test_erro_rede(self):
        m.FETCH = _ErrorFetch()
        res = m.masint_recent_earthquakes_region(-22.9, -43.2, raio_km=500)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)

    def test_usgs_earthquakes(self):
        self.stub({"earthquake.usgs.gov": _geojson(
            _quake("us1", 5.0, -22.9, -43.2, _TEMPO_MS))})
        res = m.masint_usgs_earthquakes("2026-12-01", "2026-12-07", mag_min=4.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["eventos"][0]["id"], "us1")

    def test_emsc_earthquakes(self):
        self.stub({"seismicportal.eu": _geojson(
            _quake("em1", 5.0, -22.9, -43.2, _TEMPO_MS))})
        res = m.masint_emsc_earthquakes("2026-12-01", "2026-12-07", mag_min=4.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["eventos"][0]["id"], "em1")

    def test_usgs_earthquake_detail(self):
        detalhe = _quake("us1", 6.0, -22.9, -43.2, _TEMPO_MS)
        detalhe["properties"]["products"] = {"pager": []}
        self.stub({"earthquake.usgs.gov": json.dumps(detalhe)})
        res = m.masint_usgs_earthquake_detail("us1")
        self.assertTrue(res["ok"])
        self.assertEqual(res["evento"]["magnitude"], 6.0)
        self.assertIn("pager", res["produtos_disponiveis"])


_GVP_VOLCANO = {
    "type": "Feature",
    "properties": {"Volcano_Number": 345020, "Volcano_Name": "Etna",
                   "Country": "Italy", "Region": "Italy",
                   "Volcano_Type": "Stratovolcano", "Elevation": 3357,
                   "Last_Eruption_Year": 2024},
    "geometry": {"type": "Point", "coordinates": [15.0, 37.75]},
}

_GVP_ERUPTION = {
    "type": "Feature",
    "properties": {"Volcano_Number": 345020, "Volcano_Name": "Etna",
                   "Eruption_Number": 1, "Start_Year": 2024,
                   "End_Year": 2024, "VEI": 2},
    "geometry": {"type": "Point", "coordinates": [15.0, 37.75]},
}

_EONET_EVENT = {
    "id": "EONET_1", "title": "Etna",
    "categories": [{"title": "Volcanoes"}],
    "sources": [{"url": "https://example.com/fonte"}],
    "geometry": [{"date": "2026-12-01T00:00:00Z", "coordinates": [15.0, 37.75]}],
}


class TestVulcaoRadiacaoAr(_BaseTest):
    def test_volcano_catalog_search(self):
        self.stub({"webservices.volcano.si.edu": _geojson(_GVP_VOLCANO)})
        res = m.masint_volcano_catalog_search(nome="Etna")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["vulcoes"][0]["nome"], "Etna")

    def test_volcano_eruptions_by_number(self):
        self.stub({"webservices.volcano.si.edu": _geojson(_GVP_ERUPTION)})
        res = m.masint_volcano_eruptions_by_number(345020)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["erupcoes"][0]["vei"], 2)

    def test_volcano_recent_eruptions(self):
        self.stub({"webservices.volcano.si.edu": _geojson(_GVP_ERUPTION)})
        res = m.masint_volcano_recent_eruptions(ano=2024)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["erupcoes"][0]["nome_vulcao"], "Etna")

    def test_volcano_alert_level_us(self):
        self.stub({"volcanoes.usgs.gov": json.dumps([{
            "volcanoName": "Kilauea", "alertLevel": "WATCH",
            "aviationColor": "ORANGE", "volcanoNumber": 332010,
            "latitude": 19.4, "longitude": -155.3}])})
        res = m.masint_volcano_alert_level_us()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["vulcoes"][0]["nivel_alerta"], "WATCH")

    def test_volcano_active_status(self):
        self.stub({
            "eonet.gsfc.nasa.gov": json.dumps({"events": [_EONET_EVENT]}),
            "webservices.volcano.si.edu": _geojson(_GVP_ERUPTION),
        })
        res = m.masint_volcano_active_status()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["vulcoes_ativos"][0]["vulcao"], "Etna")
        self.assertIn("gvp_volcanoes", res["vulcoes_ativos"][0]["fontes"])

    def test_radiation_nearby_safecast(self):
        self.stub({"api.safecast.org": json.dumps([{
            "value": 0.12, "unit": "uSv/h", "captured_at": "2026-12-01T00:00:00Z",
            "device_id": 123, "latitude": -22.9, "longitude": -43.2,
            "location_name": "Teste"}])})
        res = m.masint_radiation_nearby_safecast(-22.9, -43.2)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["medicoes"][0]["valor_usv_h"], 0.12)

    def test_radiation_anomaly_flag(self):
        medicoes = [{"valor_usv_h": 0.1}, {"valor_usv_h": 0.12},
                    {"valor_usv_h": 0.11}, {"valor_usv_h": 2.0}]
        res = m.masint_radiation_anomaly_flag(medicoes)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_anomalas"], 1)
        self.assertEqual(res["anomalas"][0], 2.0)

    def test_radiation_radnet_station(self):
        self.stub({"data.epa.gov": json.dumps([{
            "MONITORING_LOCATION": "CA001", "CITY": "Los Angeles",
            "STATE": "CA", "LATITUDE": "34.0", "LONGITUDE": "-118.2"}])})
        res = m.masint_radiation_radnet_station("CA")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["estacoes"][0]["id"], "CA001")

    def test_radiation_radnet_latest(self):
        self.stub({"data.epa.gov": json.dumps([{
            "MONITORING_LOCATION": "CA001", "PARAMETER": "Gamma",
            "RESULT": "0.05", "UNIT": "uR/h", "SAMPLE_DATE": "2026-12-01"}])})
        res = m.masint_radiation_radnet_latest("CA001")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["resultados"][0]["valor"], 0.05)

    def test_aqi_compute(self):
        res = m.masint_air_quality_aqi_compute(pm25=35.4)
        self.assertTrue(res["ok"])
        self.assertEqual(res["aqi"], 100)
        self.assertEqual(res["categoria"], "Moderada")

    def test_aqi_compute_sem_poluente(self):
        with self.assertRaises(ValidationError):
            m.masint_air_quality_aqi_compute()

    def test_pollutant_threshold(self):
        res = m.masint_air_quality_pollutant_threshold({"pm25": 20.0, "pm10": 10.0})
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_excedidos"], 1)
        self.assertEqual(res["excedidos"], ["pm25"])
        self.assertTrue(res["avaliacao"][0]["excedeu"])
        self.assertFalse(res["avaliacao"][1]["excedeu"])

    def test_purpleair_epa_correction(self):
        res = m.masint_air_quality_purpleair_epa_correction(100.0, 50.0)
        self.assertTrue(res["ok"])
        self.assertAlmostEqual(res["pm25_corrigido"], 53.84, places=2)


class TestOceanosAgua(_BaseTest):
    def test_tide_predictions_station(self):
        self.stub({"api.tidesandcurrents.noaa.gov": json.dumps({
            "predictions": [{"t": "2026-12-07 00:00", "v": "1.234", "type": "H"},
                            {"t": "2026-12-07 06:00", "v": "0.123", "type": "L"}]})})
        res = m.masint_tide_predictions_station("8454000", "2026-12-07", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["previsoes"][0]["altura_m"], 1.234)

    def test_tide_high_low_today(self):
        self.stub({"api.tidesandcurrents.noaa.gov": json.dumps({
            "predictions": [{"t": "2026-12-07 00:00", "v": "1.234", "type": "H"},
                            {"t": "2026-12-07 06:00", "v": "0.123", "type": "L"}]})})
        res = m.masint_tide_high_low_today("8454000")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["preia_baixa"][0]["altura_m"], 1.234)

    def test_tide_station_search(self):
        self.stub({"api.tidesandcurrents.noaa.gov": json.dumps({
            "stations": [{"id": "8454000", "name": "Providence", "state": "RI",
                          "lat": 41.8, "lng": -71.4, "type": "tidepredictions"}]})})
        res = m.masint_tide_station_search("Providence")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["estacoes"][0]["id"], "8454000")

    def test_buoy_latest_reading(self):
        texto = (
            "#YY  MM DD hh mm WDIR WSPD GST  WVHT   DPD   APD MWD  PRES  ATMP  WTMP  DEWP  VIS PTDY  TIDE\n"
            "#yr  mo dy hr mn degT m/s  m/s     m   sec   sec degT   hPa  degC  degC  degC  nmi  hPa    ft\n"
            "2026 12 06 12 00 180  5.2  6.1  1.5  8.0  9.0 180 1015.0 20.0  21.0  18.0 10.0  0.0  0.5\n"
        )
        self.stub({"ndbc.noaa.gov": texto})
        res = m.masint_buoy_latest_reading("41001")
        self.assertTrue(res["ok"])
        self.assertEqual(res["onda_m"], 1.5)
        self.assertEqual(res["vento_m_s"], 5.2)
        self.assertEqual(res["temp_agua_c"], 21.0)

    def test_marine_wave_forecast(self):
        self.stub({"marine-api.open-meteo.com": json.dumps({
            "hourly": {"time": ["2026-12-07T00:00"],
                       "wave_height": [1.2], "wave_period": [8.0],
                       "wave_direction": [180]}})})
        res = m.masint_marine_wave_forecast(-22.9, -43.2)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["previsao"][0]["altura_m"], 1.2)

    def test_streamflow_current(self):
        self.stub({"waterservices.usgs.gov": json.dumps({
            "value": {"timeSeries": [{"variable": {"variableName": "Discharge",
                                                   "variableCode": [{"value": "00060"}]},
                                      "sourceInfo": {"siteName": "Rio Teste"},
                                      "values": [{"value": [{"dateTime": "2026-12-07T00:00:00",
                                                            "value": "123.4"}]}]}]}})})
        res = m.masint_streamflow_current("01234567")
        self.assertTrue(res["ok"])
        self.assertEqual(res["vazao_m3_s"], 123.4)
        self.assertEqual(res["site_id"], "01234567")

    def test_streamflow_daily_history(self):
        self.stub({"waterservices.usgs.gov": json.dumps({
            "value": {"timeSeries": [{"variable": {"variableName": "Discharge",
                                                   "variableCode": [{"value": "00060"}]},
                                      "sourceInfo": {"siteName": "Rio Teste"},
                                      "values": [{"value": [{"dateTime": "2026-12-07",
                                                            "value": "120.0"},
                                                           {"dateTime": "2026-12-06",
                                                            "value": "110.0"}]}]}]}})})
        res = m.masint_streamflow_daily_history("01234567", "2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["serie"][0]["vazao_media"], 120.0)

    def test_streamflow_site_search(self):
        texto = (
            "agency_cd\tsite_no\tstation_nm\tdec_lat_va\tdec_long_va\tstate_cd\tcounty_cd\n"
            "5s\t15s\t50s\t16s\t16s\t2s\t3s\n"
            "USGS\t01234567\tRio Teste\t-22.9\t-43.2\t00\t000\n"
        )
        self.stub({"waterservices.usgs.gov": texto})
        res = m.masint_streamflow_site_search(estado="RJ")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["medidores"][0]["site_id"], "01234567")

    def test_hidroweb_station_search(self):
        self.stub({"portal1.snirh.gov.br": json.dumps({
            "features": [{"attributes": {"CODIGO": "12345678", "NOME": "Estação Teste",
                                         "RIO": "Rio Teste", "UF": "RJ",
                                         "MUNICIPIO": "São Gonçalo"},
                          "geometry": {"x": -43.2, "y": -22.9}}]})})
        res = m.masint_hidroweb_station_search(uf="RJ")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["estacoes"][0]["codigo"], "12345678")

    def test_hidroweb_rainfall_series(self):
        inner = ("<Dados><SerieHistorica>"
                 "<DataHora>01/01/2026 00:00:00</DataHora><Chuva>12,5</Chuva>"
                 "</SerieHistorica><SerieHistorica>"
                 "<DataHora>02/01/2026 00:00:00</DataHora><Chuva>0,0</Chuva>"
                 "</SerieHistorica></Dados>")
        soap = ("<soap:Envelope xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'>"
                "<soap:Body><HidroSerieHistoricaResponse>"
                f"<HidroSerieHistoricaResult>{inner.replace('<', '&lt;').replace('>', '&gt;')}</HidroSerieHistoricaResult>"
                "</HidroSerieHistoricaResponse></soap:Body></soap:Envelope>")
        self.stub({"telemetriaws1.ana.gov.br": soap})
        res = m.masint_hidroweb_rainfall_series("12345678", "2026-01-01", "2026-01-02")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["serie"][0]["chuva_mm"], 12.5)


class TestDesastresEspaco(_BaseTest):
    def test_natural_event_list(self):
        self.stub({"eonet.gsfc.nasa.gov": json.dumps({"events": [_EONET_EVENT]})})
        res = m.masint_natural_event_list(categoria="volcanoes")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["eventos"][0]["titulo"], "Etna")

    def test_disaster_alert_list(self):
        self.stub({"gdacs.org": json.dumps({"features": [{
            "properties": {"eventid": 123, "name": "Teste", "eventtype": "EQ",
                           "alertlevel": "red", "alertscore": 2.5,
                           "country": "Brasil", "fromdate": "2026-12-01",
                           "todate": "2026-12-02",
                           "url": {"report": "https://example.com/relatorio"}},
            "geometry": {"type": "Point", "coordinates": [-43.2, -22.9]}}]})})
        res = m.masint_disaster_alert_list()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["alertas"][0]["nivel"], "red")
        self.assertEqual(res["alertas"][0]["latitude"], -22.9)

    def test_space_weather_kp_index(self):
        agora = datetime.now(timezone.utc)
        self.stub({"services.swpc.noaa.gov": json.dumps([
            {"time_tag": agora.strftime("%Y-%m-%dT%H:%M:%SZ"), "kp_index": 3.0,
             "estimated_kp": 3.0}])})
        res = m.masint_space_weather_kp_index()
        self.assertTrue(res["ok"])
        self.assertEqual(res["kp_atual"], 3.0)

    def test_space_weather_solar_wind(self):
        agora = datetime.now(timezone.utc)
        self.stub({
            "plasma-7-day": json.dumps([{
                "time_tag": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "density": 5.0, "speed": 400.0, "temperature": 100000}]),
            "mag-7-day": json.dumps([{
                "time_tag": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "bx_gsm": 1.0, "by_gsm": 2.0, "bz_gsm": -3.0, "bt": 4.0}]),
        })
        res = m.masint_space_weather_solar_wind()
        self.assertTrue(res["ok"])
        self.assertEqual(res["serie"][0]["velocidade_km_s"], 400.0)
        self.assertEqual(res["serie"][0]["bz_nT"], -3.0)

    def test_space_weather_aurora_forecast(self):
        self.stub({"services.swpc.noaa.gov": json.dumps({
            "Observation Time": "2026-12-07T00:00:00Z",
            "Forecast Time": "2026-12-07T01:00:00Z",
            "coordinates": [[-22.9, -43.2, 45.0], [70.0, -150.0, 90.0]]})})
        res = m.masint_space_weather_aurora_forecast(-22.9, -43.2)
        self.assertTrue(res["ok"])
        self.assertEqual(res["probabilidade_pct"], 45.0)

    def test_space_weather_alerts(self):
        agora = datetime.now(timezone.utc)
        self.stub({"services.swpc.noaa.gov": json.dumps([{
            "message_type": "ALERT",
            "issue_datetime": agora.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "message_body": "teste"}])})
        res = m.masint_space_weather_alerts()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)

    def test_donki_cme_list(self):
        self.stub({"api.nasa.gov": json.dumps([{
            "activityID": "2026-12-01T00:00:00-CME-001",
            "startTime": "2026-12-01T00:00Z",
            "note": "teste", "speed": 500,
            "cmeAnalyses": [{"speed": 500, "type": "S"}]}])})
        res = m.masint_donki_cme_list("2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["cmes"][0]["velocidade_km_s"], 500)

    def test_donki_flare_list(self):
        self.stub({"api.nasa.gov": json.dumps([{
            "flrID": "2026-12-01T00:00:00-FLR-001",
            "classType": "M5.0", "peakTime": "2026-12-01T01:00Z",
            "beginTime": "2026-12-01T00:00Z", "endTime": "2026-12-01T02:00Z",
            "sourceLocation": "S10W20", "activeRegionNum": 1234,
            "linkedEvents": [{"activityID": "X"}]}])})
        res = m.masint_donki_flare_list("2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["flares"][0]["classe"], "M5.0")

    def test_donki_geomagnetic_storm(self):
        self.stub({"api.nasa.gov": json.dumps([{
            "gstID": "2026-12-01T00:00:00-GST-001",
            "startTime": "2026-12-01T00:00Z",
            "allKpIndex": [{"observedTime": "2026-12-01T00:00Z", "kpIndex": 5.0}],
            "linkedEvents": []}])})
        res = m.masint_donki_geomagnetic_storm("2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["tempestades"][0]["kp_max"], 5.0)

    def test_donki_sep_events(self):
        self.stub({"api.nasa.gov": json.dumps([{
            "sepID": "2026-12-01T00:00:00-SEP-001",
            "eventTime": "2026-12-01T00:00Z",
            "instruments": [{"displayName": "GOES"}]}])})
        res = m.masint_donki_sep_events("2026-12-01", "2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)


class TestClimaBR(_BaseTest):
    def test_weather_station_history(self):
        csv = ("date,tavg,tmin,tmax,prcp,wspd,pres\n"
               "2026-12-01,22.5,18.0,27.0,0.0,10.0,1015.0\n"
               "2026-12-02,23.0,19.0,28.0,2.5,12.0,1014.0\n")
        self.stub({"data.meteostat.net": gzip.compress(csv.encode())})
        res = m.masint_weather_station_history("10637", "2026-12-01", "2026-12-02")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["serie"][0]["temp_c"], 22.5)

    def test_weather_station_nearby(self):
        csv = ("id,name,country,latitude,longitude,elevation,daily_start,daily_end\n"
               "10637,Berlin,DE,52.5,13.4,50,2000-01-01,2026-01-01\n"
               "83779,São Paulo,BR,-23.5,-46.6,700,2000-01-01,2026-01-01\n")
        self.stub({"data.meteostat.net": gzip.compress(csv.encode())})
        res = m.masint_weather_station_nearby(-23.0, -46.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["estacao"]["estacao"], "83779")
        self.assertEqual(res["estacao"]["nome"], "São Paulo")

    def test_weather_climate_normals(self):
        csv = ("month,tavg,tmin,tmax,prcp\n"
               "1,22.0,18.0,26.0,100.0\n"
               "2,22.5,18.5,26.5,90.0\n")
        self.stub({"data.meteostat.net": gzip.compress(csv.encode())})
        res = m.masint_weather_climate_normals("83779")
        self.assertTrue(res["ok"])
        self.assertEqual(res["temp_media_c"], 22.25)

    def test_inmet_forecast_city(self):
        self.stub({"apiprevmet3.inmet.gov.br": json.dumps({
            "3304557": {"2026-12-07": {
                "manha": {"temp_min": 20, "temp_max": 28, "resumo": "Parcialmente nublado"},
                "tarde": {"temp_min": 22, "temp_max": 30, "resumo": "Chuva"}}}})})
        res = m.masint_inmet_forecast_city(3304557)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["previsao"][0]["periodo"], "manha")

    def test_inmet_station_list(self):
        self.stub({"apiprevmet3.inmet.gov.br": json.dumps([{
            "CD_ESTACAO": "A636", "DC_NOME": "RIO DE JANEIRO", "SG_ESTADO": "RJ",
            "VL_LATITUDE": "-22.9", "VL_LONGITUDE": "-43.2"}])})
        res = m.masint_inmet_station_list("RJ")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["estacoes"][0]["codigo"], "A636")

    def test_inmet_historical_year(self):
        conteudo = (
            "Regiao;UF;Estacao;Codigo;Latitude;Longitude;Altitude;Data Fundacao\n"
            "SE;RJ;RIO DE JANEIRO;A636;-22.9;-43.2;10;01/01/2000\n"
            "Data;Hora UTC;Temp. Ins. (C);Umi. Ins. (%);Chuva (mm);Vel. Vento (m/s);Pressao (hPa)\n"
            "07/12/2026;00 UTC;25,5;70;0,0;3,2;1015,0\n"
            "07/12/2026;01 UTC;25,0;71;0,0;3,0;1015,5\n"
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("A636_2026.csv", conteudo)
        self.stub({"portal.inmet.gov.br": buf.getvalue()})
        res = m.masint_inmet_historical_year("A636", 2026)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["registros"][0]["temp_c"], 25.5)

    def test_nasa_power_daily(self):
        self.stub({"power.larc.nasa.gov": json.dumps({
            "properties": {"parameter": {
                "T2M": {"20261201": 25.0, "20261202": 26.0},
                "ALLSKY_SFC_SW_DWN": {"20261201": 20.0, "20261202": 21.0}}}})})
        res = m.masint_nasa_power_daily(-22.9, -43.2, "2026-12-01", "2026-12-02")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["serie"][0]["temp_c"], 25.0)

    def test_lightning_daily_tiles(self):
        csv = ("latitude,longitude,flash_count\n"
               "-22.91,-43.21,3\n"
               "-22.95,-43.25,2\n")
        self.stub({"ncei.noaa.gov": csv})
        res = m.masint_lightning_daily_tiles("2026-12-01", [-43.4, -23.0, -43.0, -22.0])
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_grades"], 1)
        self.assertEqual(res["total_raios"], 2)

    def test_cemaden_rain_gauge(self):
        self.stub({"geoportal.sgb.gov.br": json.dumps({
            "features": [{"attributes": {"NOME": "PCD 1", "UF": "RJ",
                                         "MUNICIPIO": "São Gonçalo", "CHUVA_MM": 12.5},
                          "geometry": {"x": -43.0, "y": -22.8}}]})})
        res = m.masint_cemaden_rain_gauge(uf="RJ")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["estacoes"][0]["chuva_mm"], 12.5)


_INPE_LISTAGEM = ('<html><body><a href="focos_20261207.csv">focos_20261207.csv</a>'
                  '<a href="focos_mensal_202612.csv">focos_mensal_202612.csv</a></body></html>')

_INPE_CSV = ("lat,lon,data_hora_gmt,satelite,pais,estado,municipio,bioma,frp\n"
             "-22.9,-43.2,2026-12-07 00:00:00,AQUA_M-T,Brasil,RJ,São Gonçalo,Mata Atlântica,45.2\n"
             "-23.0,-43.3,2026-12-07 01:00:00,AQUA_M-T,Brasil,SP,São Paulo,Cerrado,12.1\n")

_TERRA_CAPABILITIES = ("<WFS_Capabilities><FeatureTypeList><FeatureType>"
                       "<Name>terrabrasilis:prodes_amazonia_2024</Name>"
                       "</FeatureType><FeatureType>"
                       "<Name>terrabrasilis:deter_b_amazonia_alertas</Name>"
                       "</FeatureType></FeatureTypeList></WFS_Capabilities>")

_DETER_GEOJSON = _geojson({
    "type": "Feature",
    "properties": {"data": "2026-12-01", "area_ha": 12.5,
                   "municipio": "Altamira", "uf": "PA", "classe": "desmatamento"},
    "geometry": {"type": "Polygon", "coordinates": [[[[-52.0, -3.0], [-52.1, -3.0],
                                                      [-52.1, -3.1], [-52.0, -3.1],
                                                      [-52.0, -3.0]]]]},
})


class TestFogoFlorestaCorrelacao(_BaseTest):
    def test_fire_hotspot_inpe_day(self):
        self.stub({
            "focos_20261207.csv": _INPE_CSV,
            "queimadas/queimadas/": _INPE_LISTAGEM,
        })
        res = m.masint_fire_hotspot_inpe_day("2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["focos"][0]["municipio"], "São Gonçalo")

    def test_fire_hotspot_inpe_month(self):
        self.stub({
            "focos_mensal_202612.csv": _INPE_CSV,
            "queimadas/queimadas/": _INPE_LISTAGEM,
        })
        res = m.masint_fire_hotspot_inpe_month(2026, 12)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["por_municipio"][0]["municipio"], "São Gonçalo")

    def test_fire_hotspot_frp_rank(self):
        self.stub({
            "focos_20261207.csv": _INPE_CSV,
            "queimadas/queimadas/": _INPE_LISTAGEM,
        })
        res = m.masint_fire_hotspot_frp_rank("2026-12-07")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_com_frp"], 2)
        self.assertEqual(res["ranking"][0]["frp"], 45.2)

    def test_deforestation_prodes_year(self):
        self.stub({
            "GetCapabilities": _TERRA_CAPABILITIES,
            "terrabrasilis.dpi.inpe.br": _geojson({
                "type": "Feature",
                "properties": {"area": 1234.5, "ano": 2024},
                "geometry": {"type": "Polygon", "coordinates": []},
            }),
        })
        res = m.masint_deforestation_prodes_year(2024, "amazonia")
        self.assertTrue(res["ok"])
        self.assertEqual(res["area_km2"], 1234.5)

    def test_deforestation_deter_alerts(self):
        self.stub({"terrabrasilis.dpi.inpe.br": _DETER_GEOJSON})
        res = m.masint_deforestation_deter_alerts(dias=30, bioma="amazonia")
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["alertas"][0]["municipio"], "Altamira")

    def test_event_correlation_matrix(self):
        eventos_a = [{"hora_utc": "2026-12-01T00:00:00Z", "latitude": -22.9, "longitude": -43.2}]
        eventos_b = [{"hora_utc": "2026-12-01T00:30:00Z", "latitude": -22.9, "longitude": -43.2},
                     {"hora_utc": "2026-12-02T00:00:00Z", "latitude": -22.9, "longitude": -43.2}]
        res = m.masint_event_correlation_matrix(eventos_a, eventos_b, janela_h=1.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["pares"][0]["delta_horas"], 0.5)

    def test_hazard_brief_region(self):
        hoje = datetime.now(timezone.utc).strftime("%Y%m%d")
        listagem = ('<html><body><a href="focos_' + hoje + '.csv">focos</a></body></html>')
        self.stub({
            "earthquake.usgs.gov": _geojson(_quake("us1", 5.0, -22.9, -43.2, _TEMPO_MS)),
            "eonet.gsfc.nasa.gov": json.dumps({"events": [_EONET_EVENT]}),
            "gdacs.org": json.dumps({"features": [{
                "properties": {"eventid": 1, "name": "Teste", "eventtype": "EQ",
                               "alertlevel": "red", "alertscore": 2.5,
                               "country": "Brasil", "fromdate": "2026-12-01",
                               "todate": "2026-12-02",
                               "url": {"report": "https://example.com"}},
                "geometry": {"type": "Point", "coordinates": [-43.2, -22.9]}}]}),
            "focos_": _INPE_CSV,
            "queimadas/queimadas/": listagem,
            "webservices.volcano.si.edu": _geojson(_GVP_ERUPTION),
        })
        res = m.masint_hazard_brief_region(-22.9, -43.2)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_sismos"], 1)
        self.assertEqual(res["total_focos"], 2)
        self.assertEqual(res["total_alertas"], 1)
        self.assertEqual(res["falhas"], [])

    def test_measurement_outlier_detect(self):
        res = m.masint_measurement_outlier_detect([10.0, 11.0, 10.0, 12.0, 11.0, 10.0, 100.0])
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_outliers"], 1)
        self.assertEqual(res["outliers"][0]["valor"], 100.0)

    def test_measurement_outlier_detect_poucos_dados(self):
        with self.assertRaises(ValidationError):
            m.masint_measurement_outlier_detect([1.0, 2.0])

    def test_sources(self):
        self.assertEqual(len(m.SOURCES), 27)
        self.assertIn("usgs_earthquakes", m.SOURCES)
        self.assertIn("inmet", m.SOURCES)
        for nome, fonte in m.SOURCES.items():
            self.assertTrue(fonte["name"])
            self.assertIn("functions", fonte)


if __name__ == "__main__":
    unittest.main()
