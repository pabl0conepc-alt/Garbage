"""Testes de xint_medint — fontes de saúde pública (MEDINT).

Fixtures sintéticas em memória, sem rede ao vivo: o fetcher é passado
por parâmetro (stubs que devolvem FetchResult prontos).
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_medint as med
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


class _RoutingStub:
    """Stub que escolhe o resultado pelo trecho da URL."""

    def __init__(self, routes: list[tuple[str, FetchResult]]):
        self.routes = routes
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        for needle, result in self.routes:
            if needle in url:
                return result
        raise AssertionError(f"URL sem rota no stub: {url}")


class _RaisingStub:
    """Stub que levanta NetworkError (simula timeout/falha de rede)."""

    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        raise NetworkError("tempo esgotado")


_OPENFDA_LABEL = {
    "meta": {"results": {"total": 1}},
    "results": [
        {
            "openfda": {
                "brand_name": ["Aspirina"],
                "generic_name": ["ácido acetilsalicílico"],
                "manufacturer_name": ["Fabricante Teste"],
                "substance_name": ["ácido acetilsalicílico"],
                "product_type": ["HUMAN OTC DRUG"],
                "route": ["ORAL"],
            },
            "indications_and_usage": ["Dor e febre."],
            "dosage_and_administration": ["1 comprimido a cada 8 horas."],
            "warnings": ["Não use em caso de alergia."],
            "adverse_reactions": ["Náusea."],
            "contraindications": ["Úlcera ativa."],
            "effective_time": "20240101",
            "version": "1",
        }
    ],
}

_OPENFDA_EVENTS = {
    "meta": {"results": {"total": 120}},
    "results": [
        {"term": "Nausea", "count": 45},
        {"term": "Headache", "count": 30},
    ],
}

_OPENFDA_RECALLS = {
    "meta": {"results": {"total": 1}},
    "results": [
        {
            "recall_number": "D-1234-2026",
            "recalling_firm": "Empresa X",
            "openfda": {"brand_name": ["Remédio Y"]},
            "product_description": "Comprimidos 100 mg",
            "reason_for_recall": "Contaminação",
            "classification": "Class II",
            "status": "Ongoing",
            "recall_initiation_date": "20260115",
            "center_classification_date": "20260201",
            "distribution_pattern": "Nacional",
            "code_info": "Lote 123",
        }
    ],
}

_OPENFDA_DEVICE = {
    "meta": {"results": {"total": 1}},
    "results": [
        {
            "event_type": "Malfunction",
            "date_received": "2026-01-10",
            "report_number": "123",
            "device": {
                "generic_name": "Marca-passo",
                "brand_name": "Marca X",
                "manufacturer_d_name": "Fabricante Y",
                "model_number": "M1",
            },
            "product_problems": ["Falha de bateria"],
            "event_description": ["O dispositivo falhou."],
            "patient": {"patient_age": "65", "patient_sex": "Male"},
        }
    ],
}

_RXNAV_DRUGS = {
    "drugGroup": {
        "conceptGroup": [
            {
                "conceptProperties": [
                    {"rxcui": "1191", "name": "aspirin", "tty": "IN", "language": "eng"},
                    {"rxcui": "1191034", "name": "Aspirin 100 MG", "tty": "SCD", "language": "eng"},
                ]
            }
        ]
    }
}

_RXNAV_RXCUI = {"idGroup": {"rxnormId": ["1191"]}}


class OpenFDATests(unittest.TestCase):
    def test_drug_label_sucesso(self):
        stub = _Stub(_result(200, _json_body(_OPENFDA_LABEL)))
        out = med.medint_openfda_drug_label("aspirina", limit=5, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "openfda")
        self.assertEqual(out["total"], 1)
        label = out["labels"][0]
        self.assertEqual(label["brand_name"], "Aspirina")
        self.assertEqual(label["generic_name"], "ácido acetilsalicílico")
        self.assertEqual(label["indications_and_usage"], "Dor e febre.")
        self.assertIn("api.fda.gov", stub.calls[0]["url"])
        self.assertEqual(stub.calls[0]["allowed_hosts"], ("api.fda.gov",))

    def test_drug_label_404(self):
        stub = _Stub(_result(404, b'{"error": {"code": "NOT_FOUND"}}'))
        out = med.medint_openfda_drug_label("inexistente", fetcher=stub)
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_drug_label_erro_rede(self):
        out = med.medint_openfda_drug_label("aspirina", fetcher=_RaisingStub())
        self.assertFalse(out["ok"])
        self.assertIn("rede", out["error"])

    def test_drug_label_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            med.medint_openfda_drug_label("")

    def test_adverse_events_sucesso(self):
        stub = _Stub(_result(200, _json_body(_OPENFDA_EVENTS)))
        out = med.medint_openfda_drug_adverse_events("aspirina", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_reports"], 120)
        self.assertEqual(out["reactions"][0], {"reaction": "Nausea", "count": 45})
        self.assertIn("count=patient.reaction.reactionmeddrapt.exact", stub.calls[0]["url"])

    def test_drug_recalls_por_produto(self):
        stub = _Stub(_result(200, _json_body(_OPENFDA_RECALLS)))
        out = med.medint_openfda_drug_recalls(drug="Remédio Y", fetcher=stub)
        self.assertTrue(out["ok"])
        recall = out["recalls"][0]
        self.assertEqual(recall["recall_number"], "D-1234-2026")
        self.assertEqual(recall["recalling_firm"], "Empresa X")
        self.assertEqual(recall["reason_for_recall"], "Contaminação")

    def test_drug_recalls_sem_filtro(self):
        with self.assertRaises(ValidationError):
            med.medint_openfda_drug_recalls()

    def test_device_events_sucesso(self):
        stub = _Stub(_result(200, _json_body(_OPENFDA_DEVICE)))
        out = med.medint_openfda_device_events("marca-passo", fetcher=stub)
        self.assertTrue(out["ok"])
        event = out["events"][0]
        self.assertEqual(event["event_type"], "Malfunction")
        self.assertEqual(event["generic_name"], "Marca-passo")
        self.assertEqual(event["product_problems"], ["Falha de bateria"])


class RxNavTests(unittest.TestCase):
    def test_drug_lookup_sucesso(self):
        stub = _Stub(_result(200, _json_body(_RXNAV_DRUGS)))
        out = med.medint_rxnorm_drug_lookup("aspirin", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["concepts"]), 2)
        self.assertEqual(out["concepts"][0]["rxcui"], "1191")
        self.assertEqual(out["concepts"][0]["tty"], "IN")
        self.assertIn("rxnav.nlm.nih.gov", stub.calls[0]["url"])

    def test_interactions_por_rxcui(self):
        payload = {
            "interactionTypeGroup": {
                "interactionType": [
                    {
                        "name": "Drug-Drug",
                        "interactionPair": [
                            {
                                "interactionConcept": [
                                    {"minConceptItem": {"rxcui": "456", "name": "warfarin", "tty": "IN"}}
                                ],
                                "description": "Aumenta o risco de sangramento.",
                                "severity": "high",
                            }
                        ],
                    }
                ]
            }
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_rxnorm_drug_interactions(rxcui="1191", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["rxcui"], "1191")
        inter = out["interactions"][0]
        self.assertEqual(inter["description"], "Aumenta o risco de sangramento.")
        self.assertEqual(inter["interacts_with"][0]["name"], "warfarin")

    def test_interactions_resolve_nome(self):
        rxcui_payload = {"idGroup": {"rxnormId": ["1191"]}}
        interaction_payload = {"interactionTypeGroup": []}
        stub = _RoutingStub(
            [
                ("rxcui.json", _result(200, _json_body(rxcui_payload))),
                ("interaction.json", _result(200, _json_body(interaction_payload))),
            ]
        )
        out = med.medint_rxnorm_drug_interactions(drug="aspirin", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["rxcui"], "1191")
        self.assertEqual(len(stub.calls), 2)

    def test_interactions_sem_identificador(self):
        with self.assertRaises(ValidationError):
            med.medint_rxnorm_drug_interactions()

    def test_interactions_rxcui_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_rxnorm_drug_interactions(rxcui="abc")


_CT_STUDY = {
    "protocolSection": {
        "identificationModule": {
            "nctId": "NCT01234567",
            "briefTitle": "Estudo de teste",
            "officialTitle": "Estudo oficial de teste",
            "acronym": "TESTE",
        },
        "statusModule": {
            "overallStatus": "RECRUITING",
            "startDateStruct": {"date": "2024-01-01"},
            "completionDateStruct": {"date": "2026-01-01"},
        },
        "sponsorCollaboratorsModule": {
            "leadSponsor": {"name": "Fiocruz", "class": "OTHER"}
        },
        "designModule": {"studyType": "INTERVENTIONAL", "phases": ["PHASE2"]},
    }
}


class ClinicalTrialsTests(unittest.TestCase):
    def test_search_sucesso(self):
        payload = {"totalCount": 1, "studies": [_CT_STUDY]}
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_clinicaltrials_search(condition="dengue", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_count"], 1)
        study = out["studies"][0]
        self.assertEqual(study["nct_id"], "NCT01234567")
        self.assertEqual(study["overall_status"], "RECRUITING")
        self.assertEqual(study["lead_sponsor"], "Fiocruz")
        self.assertIn("clinicaltrials.gov", stub.calls[0]["url"])
        self.assertIn("query.cond=dengue", stub.calls[0]["url"])

    def test_search_sem_filtro(self):
        with self.assertRaises(ValidationError):
            med.medint_clinicaltrials_search()

    def test_study_sucesso(self):
        detail = dict(_CT_STUDY)
        detail["protocolSection"] = dict(_CT_STUDY["protocolSection"])
        detail["protocolSection"]["eligibilityModule"] = {
            "eligibilityCriteria": "Adultos 18-65 anos.",
            "minimumAge": "18 Years",
            "maximumAge": "65 Years",
            "sex": "ALL",
            "healthyVolunteers": True,
        }
        detail["protocolSection"]["contactsLocationsModule"] = {
            "locations": [
                {
                    "facility": "Hospital Teste",
                    "city": "Rio de Janeiro",
                    "state": "RJ",
                    "country": "Brazil",
                    "status": "RECRUITING",
                }
            ]
        }
        detail["protocolSection"]["armsInterventionsModule"] = {
            "interventions": [{"type": "DRUG", "name": "Vacina X", "description": "Dose única."}]
        }
        detail["protocolSection"]["outcomesModule"] = {
            "primaryOutcomes": [{"measure": "Imunogenicidade"}]
        }
        detail["resultsSection"] = {}
        stub = _Stub(_result(200, _json_body(detail)))
        out = med.medint_clinicaltrials_study("NCT01234567", fetcher=stub)
        self.assertTrue(out["ok"])
        study = out["study"]
        self.assertEqual(study["brief_title"], "Estudo de teste")
        self.assertEqual(study["eligibility_criteria"], "Adultos 18-65 anos.")
        self.assertEqual(study["locations"][0]["city"], "Rio de Janeiro")
        self.assertEqual(study["interventions"][0]["name"], "Vacina X")
        self.assertEqual(study["primary_outcomes"], ["Imunogenicidade"])

    def test_study_nct_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_clinicaltrials_study("123")

    def test_by_sponsor_sucesso(self):
        payload = {"totalCount": 2, "studies": [_CT_STUDY, _CT_STUDY]}
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_clinicaltrials_by_sponsor("Fiocruz", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_count"], 2)
        self.assertEqual(out["by_status"], {"RECRUITING": 2})
        self.assertIn("query.spons=Fiocruz", stub.calls[0]["url"])


class WHOGHOTests(unittest.TestCase):
    def test_indicator_sucesso(self):
        payload = {
            "value": [
                {"IndicatorCode": "LIFE_0000000029", "SpatialDim": "BRA", "TimeDim": 2021, "Value": 74.9},
                {"IndicatorCode": "LIFE_0000000029", "SpatialDim": "BRA", "TimeDim": 2020, "Value": 75.1},
            ]
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_who_gho_indicator("LIFE_0000000029", country="BRA", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["points"], [{"year": 2020, "value": 75.1}, {"year": 2021, "value": 74.9}])
        self.assertIn("ghoapi.azureedge.net", stub.calls[0]["url"])

    def test_indicator_pais_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_who_gho_indicator("LIFE_0000000029", country="BR")


class CDCTests(unittest.TestCase):
    def test_dataset_search_sucesso(self):
        payload = {
            "resultSetSize": 1,
            "results": [
                {
                    "resource": {
                        "name": "Dataset de teste",
                        "description": "Dados de saúde.",
                        "id": "abcd-1234",
                        "type": "dataset",
                        "updatedAt": "2026-01-01T00:00:00.000Z",
                    },
                    "link": "https://data.cdc.gov/d/abcd-1234",
                    "permalink": "https://data.cdc.gov/d/abcd-1234",
                }
            ],
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_cdc_dataset_search("diabetes", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["datasets"][0]["dataset_id"], "abcd-1234")
        self.assertIn("api.us.socrata.com", stub.calls[0]["url"])


class UKHSATests(unittest.TestCase):
    def test_indicator_sucesso(self):
        payload = {
            "count": 2,
            "results": [
                {"date": "2026-12-06", "metric_value": 123, "geography": "England", "metric": "COVID-19_cases_casesByDay"},
                {"date": "2026-12-05", "metric_value": 110, "geography": "England", "metric": "COVID-19_cases_casesByDay"},
            ],
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_ukhsa_indicator(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["points"][0]["date"], "2026-12-05")
        self.assertEqual(out["points"][1]["value"], 123.0)
        self.assertIn("api.ukhsa-dashboard.data.gov.uk", stub.calls[0]["url"])
        self.assertIn("COVID-19_cases_casesByDay", stub.calls[0]["url"])

    def test_indicator_limit_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_ukhsa_indicator(limit=400)


class OpenDataSUSTests(unittest.TestCase):
    def test_catalog_sucesso(self):
        payload = {
            "success": True,
            "result": {
                "count": 1,
                "results": [
                    {
                        "title": "SRAG 2025",
                        "name": "srag-2025",
                        "notes": "Casos de SRAG.",
                        "metadata_modified": "2026-01-01T00:00:00",
                        "resources": [
                            {"name": "SRAG 2025 CSV", "format": "CSV", "url": "https://exemplo.test/srag.csv"}
                        ],
                    }
                ],
            },
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_opendatasus_catalog("srag", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["datasets"][0]["title"], "SRAG 2025")
        self.assertEqual(out["datasets"][0]["resources"][0]["format"], "CSV")
        self.assertIn("opendatasus.saude.gov.br", stub.calls[0]["url"])


class InfoGripeTests(unittest.TestCase):
    def test_series_sucesso(self):
        tree = [
            {"type": "blob", "name": "RJ_2025.csv"},
            {"type": "blob", "name": "SP_2025.csv"},
            {"type": "tree", "name": "outros"},
        ]
        csv_text = (
            "semana,ano,casos_estimados,nivel_alerta\n"
            "48,2025,1234.5,amarelo\n"
            "49,2025,1500.0,laranja\n"
        ).encode("utf-8")
        stub = _RoutingStub(
            [
                ("repository/tree", _result(200, _json_body(tree))),
                ("/-/raw/", _result(200, csv_text)),
            ]
        )
        out = med.medint_infogripe_series("RJ", year=2025, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["uf"], "RJ")
        self.assertEqual(out["file"], "RJ_2025.csv")
        self.assertEqual(len(out["series"]), 2)
        self.assertEqual(out["series"][0]["week"], 48)
        self.assertEqual(out["series"][0]["cases"], 1234.5)
        self.assertEqual(out["series"][1]["alert_level"], "laranja")

    def test_series_arquivo_ausente(self):
        tree = [{"type": "blob", "name": "SP_2025.csv"}]
        stub = _Stub(_result(200, _json_body(tree)))
        out = med.medint_infogripe_series("RJ", year=2025, fetcher=stub)
        self.assertFalse(out["ok"])
        self.assertIn("RJ", out["error"])

    def test_series_uf_invalida(self):
        with self.assertRaises(ValidationError):
            med.medint_infogripe_series("RJX")


class CNESTests(unittest.TestCase):
    def test_search_sucesso(self):
        payload = {
            "total": 1,
            "results": [
                {
                    "cnes": "1234567",
                    "nome_fantasia": "UBS Teste",
                    "tipo": "Unidade Básica de Saúde",
                    "municipio": "São Gonçalo",
                    "codigo_municipio": "3304904",
                    "uf": "RJ",
                    "endereco": "Rua Teste, 1",
                    "telefone": "(21) 9999-9999",
                    "status": "Ativo",
                }
            ],
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_cnes_establishment_search(codigo_municipio="3304904", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        est = out["establishments"][0]
        self.assertEqual(est["cnes"], "1234567")
        self.assertEqual(est["nome"], "UBS Teste")
        self.assertEqual(est["municipio"], "São Gonçalo")
        self.assertIn("apidadosabertos.saude.gov.br", stub.calls[0]["url"])
        self.assertIn("codigo_municipio=3304904", stub.calls[0]["url"])

    def test_search_sem_filtro(self):
        with self.assertRaises(ValidationError):
            med.medint_cnes_establishment_search()

    def test_search_municipio_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_cnes_establishment_search(codigo_municipio="123")


class OutbreakTests(unittest.TestCase):
    def test_variant_sucesso(self):
        payload = {
            "results": [
                {
                    "date": "2026-11-01",
                    "location_id": "Brazil",
                    "lineage": "XBB.1.5",
                    "lineage_count": 120,
                    "total_count": 1000,
                    "proportion": 0.12,
                }
            ]
        }
        stub = _Stub(_result(200, _json_body(payload)))
        out = med.medint_outbreak_info_variant("XBB.1.5", location="Brazil", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["points"][0]["proportion"], 0.12)
        self.assertEqual(out["points"][0]["lineage_count"], 120)
        self.assertIn("api.outbreak.info", stub.calls[0]["url"])

    def test_variant_data_invalida(self):
        with self.assertRaises(ValidationError):
            med.medint_outbreak_info_variant("XBB.1.5", start_date="01/11/2026")


class ProMEDTests(unittest.TestCase):
    def test_rss_sucesso(self):
        rss = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>ProMED</title>
<item><title>Surto de dengue no Brasil</title>
<link>https://promedmail.org/promed-post/1</link>
<pubDate>Sat, 06 Dec 2026 10:00:00 GMT</pubDate>
<description>Alerta de dengue.</description>
<guid>1</guid><category>Dengue</category></item>
<item><title>Gripe aviária</title>
<link>https://promedmail.org/promed-post/2</link>
<pubDate>Fri, 05 Dec 2026 10:00:00 GMT</pubDate>
<description>Alerta de gripe.</description>
<guid>2</guid></item>
</channel></rss>""".encode("utf-8")
        stub = _Stub(_result(200, rss))
        out = med.medint_promed_rss(limit=5, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["alerts"]), 2)
        self.assertEqual(out["alerts"][0]["title"], "Surto de dengue no Brasil")
        self.assertEqual(out["alerts"][0]["categories"], ["Dengue"])
        self.assertIn("promedmail.org", stub.calls[0]["url"])

    def test_rss_invalido(self):
        stub = _Stub(_result(200, b"nao e xml"))
        out = med.medint_promed_rss(fetcher=stub)
        self.assertFalse(out["ok"])


class OWIDTests(unittest.TestCase):
    def test_grapher_series_sucesso(self):
        csv_text = (
            "Entity,Code,Year,life-expectancy\n"
            "Brazil,BRA,2020,75.9\n"
            "Brazil,BRA,2021,74.8\n"
            "Argentina,ARG,2021,76.1\n"
        ).encode("utf-8")
        stub = _Stub(_result(200, csv_text))
        out = med.medint_owid_grapher_series("life-expectancy", country="BRA", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["points"]), 2)
        self.assertEqual(out["points"][0], {"entity": "Brazil", "code": "BRA", "year": 2020, "value": 75.9})
        self.assertIn("ourworldindata.org/grapher/life-expectancy.csv", stub.calls[0]["url"])

    def test_grapher_slug_invalido(self):
        with self.assertRaises(ValidationError):
            med.medint_owid_grapher_series("Life Expectancy!")


class SourcesTests(unittest.TestCase):
    def test_sources_cobrem_funcoes(self):
        listed = {fn for info in med.SOURCES.values() for fn in info["functions"]}
        self.assertEqual(listed, set(med.__all__))


if __name__ == "__main__":
    unittest.main()
