"""Testes dos conectores OSINT de patentes — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_patents.FETCH`` trocado por stub). As
funções só-web (Espacenet, Google Patents, PATENTSCOPE) não fazem rede:
só montam a URL de busca pública.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_patents as patents
from garbage_intel.net import FetchResult

ALL_KEYS = {
    "EPO_OPS_CLIENT_ID": "test-ops-id",
    "EPO_OPS_CLIENT_SECRET": "test-ops-secret",
    "USPTO_API_KEY": "test-uspto-key",
    "LENS_API_KEY": "test-lens-key",
}

# --- Fixtures ----------------------------------------------------------------

OPS_SEARCH_PAYLOAD = {
    "ops:world-patent-data": {
        "ops:biblio-search": {
            "@total-result-count": "2",
            "ops:search-result": {
                "ops:publication-reference": [
                    {"document-id": [
                        {"$": "EP3845678A1", "@document-id-type": "epodoc"},
                        {"$": "EP3845678", "@document-id-type": "docdb"},
                    ]},
                    {"document-id": [
                        {"$": "EP3845679A1", "@document-id-type": "epodoc"},
                    ]},
                ]
            },
        }
    }
}

OPS_BIBLIO_PAYLOAD = {
    "ops:world-patent-data": {
        "ops:exchange-documents": {
            "ops:exchange-document": {
                "ops:biblio": {
                    "ops:invention-title": {"$": "Test Widget"},
                    "ops:publication-reference": {
                        "document-id": [
                            {"@document-id-type": "epodoc", "$": "EP3845678A1"},
                            {"@document-id-type": "docdb",
                             "country": {"$": "EP"}, "doc-number": {"$": "3845678"},
                             "kind": {"$": "A1"}, "date": {"$": "2021-06-02"}},
                        ]
                    },
                    "ops:application-reference": {
                        "document-id": [
                            {"@document-id-type": "docdb",
                             "country": {"$": "EP"}, "doc-number": {"$": "20123456"},
                             "date": {"$": "2020-06-01"}},
                        ]
                    },
                    "ops:parties": {
                        "ops:applicants": {
                            "ops:applicant": [
                                {"ops:applicant-name": {"ops:name": {"$": "Acme Corp"}}},
                                {"ops:applicant-name": {"ops:name": {"$": "Beta Ltda"}}},
                            ]
                        },
                        "ops:inventors": {
                            "ops:inventor": {
                                "ops:inventor-name": {"ops:name": {"$": "Ada Lovelace"}}
                            }
                        },
                    },
                    "ops:classifications": {
                        "ops:classification-ipc": [
                            {"ops:text": {"$": "G06F 1/00"}},
                            {"ops:text": {"$": "H04L 9/00"}},
                        ]
                    },
                    "ops:abstract": {"ops:p": {"$": "Um widget de teste."}},
                }
            }
        }
    }
}

OPS_FAMILY_PAYLOAD = {
    "ops:world-patent-data": {
        "ops:patent-family": {
            "ops:family-member": [
                {"document-id": [
                    {"$": "EP3845678A1", "@document-id-type": "epodoc"},
                    {"$": "EP3845678", "@document-id-type": "docdb"},
                ]},
                {"document-id": [
                    {"$": "US11234567B2", "@document-id-type": "epodoc"},
                ]},
            ]
        }
    }
}

OPS_LEGAL_PAYLOAD = {
    "ops:world-patent-data": {
        "ops:legal": {
            "ops:legal-event": [
                {"@code": "PGFP", "@date": "2021-06-02",
                 "ops:description": {"$": "Pagamento de taxa"}},
                {"@code": "RAP1", "@date": "2022-01-15",
                 "ops:description": {"$": "Transferência"}},
            ]
        }
    }
}

USPTO_PAYLOAD = {
    "total": 1,
    "results": [
        {"patentNumber": "11234567", "title": "Test Widget",
         "inventors": ["Ada Lovelace"], "assignees": ["Acme Corp"],
         "filingDate": "2020-06-01", "grantDate": "2021-06-02",
         "abstract": "Um widget de teste."},
    ],
}

LENS_PATENT_PAYLOAD = {
    "total": 1,
    "data": [
        {"lens_id": "001-1", "title": "Test Widget", "abstract": "Um widget.",
         "applicants": [{"name": "Acme Corp"}],
         "inventors": [{"first_name": "Ada", "last_name": "Lovelace"}],
         "publication_date": "2021-06-02", "jurisdiction": "EP",
         "doc_number": "3845678", "kind_code": "A1",
         "cited_by_patent_count": 3},
    ],
}

LENS_SCHOLAR_PAYLOAD = {
    "total": 1,
    "data": [
        {"lens_id": "s-1", "title": "Paper Teste", "abstract": "Resumo.",
         "authors": [{"first_name": "Ada", "last_name": "Lovelace"}],
         "publication_date": "2021-01-01",
         "journal": {"name": "Nature"}, "cited_by_count": 5},
    ],
}

PEDS_PAYLOAD = {
    "queryResults": {
        "searchResponse": {
            "response": {
                "numFound": 1,
                "docs": [
                    {"applId": "15777027", "patentNumber": "11234567",
                     "appFilingDate": "2020-06-01T00:00:00Z",
                     "appStatus": "Patented", "appType": "Utility",
                     "inventorName": ["Ada Lovelace"],
                     "applicantName": ["Acme Corp"]},
                ],
            }
        }
    }
}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _PatentsTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = patents.FETCH
        self.stub = _StubFetch(self.routes)
        patents.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        patents.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_patent_number_ep_e_us(self):
        self.assertEqual(patents._require_patent_number("EP3845678A1"), "EP3845678A1")
        self.assertEqual(patents._require_patent_number("us11234567b2"), "US11234567B2")
        self.assertEqual(patents._require_patent_number("EP 3845678 A1"), "EP3845678A1")

    def test_patent_number_so_digitos(self):
        self.assertEqual(patents._require_patent_number("11234567"), "11234567")

    def test_patent_number_invalido(self):
        for bad in ("", "   ", "EP", "EP123", "123456789012345", "EP3845678!"):
            with self.assertRaises(ValidationError, msg=bad):
                patents._require_patent_number(bad)

    def test_application_number(self):
        self.assertEqual(patents._require_application_number("15777027"), "15777027")
        self.assertEqual(patents._require_application_number("15/777,027"), "15777027")

    def test_application_number_invalido(self):
        for bad in ("", "12345", "1234567890123", "15/ABC,027", "AN15777027"):
            with self.assertRaises(ValidationError, msg=bad):
                patents._require_application_number(bad)


# --- EPO OPS ----------------------------------------------------------------

def _ops_dispatch(url: str):
    if url.endswith("/auth/accesstoken"):
        return 200, {"access_token": "tok-test", "expires_in": 1200}, {}
    if "/published-data/search" in url:
        return 200, OPS_SEARCH_PAYLOAD, {}
    if url.endswith("/biblio"):
        return 200, OPS_BIBLIO_PAYLOAD, {}
    if "/family/publication/" in url:
        return 200, OPS_FAMILY_PAYLOAD, {}
    if "/legal/publication/" in url:
        return 200, OPS_LEGAL_PAYLOAD, {}
    return 404, None, {}


class TestOps(_PatentsTestCase):
    routes = {"https://ops.epo.org/3.2/": _ops_dispatch}

    def test_search_sucesso(self):
        result = patents.ops_search("ti=widget", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "epo_ops")
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["results"]), 2)
        self.assertEqual(result["results"][0]["epodoc"], "EP3845678A1")
        self.assertEqual(result["results"][0]["docdb"], "EP3845678")
        self.assertEqual(result["results"][1]["publication_number"], "EP3845679A1")
        self.assertIn("Range=1-5", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("ops.epo.org", kwargs["allowed_hosts"])
        self.assertIn("Bearer tok-test", kwargs["headers"]["Authorization"])

    def test_token_usa_basic_auth(self):
        patents.ops_search("ti=widget")
        url, kwargs = self.stub.calls[0]
        self.assertTrue(url.endswith("/auth/accesstoken"))
        self.assertEqual(kwargs["method"], "POST")
        self.assertTrue(kwargs["headers"]["Authorization"].startswith("Basic "))
        self.assertEqual(kwargs["body"], b"grant_type=client_credentials")

    def test_biblio_sucesso(self):
        result = patents.ops_biblio("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Test Widget")
        self.assertEqual(result["publication_date"], "2021-06-02")
        self.assertEqual(result["kind"], "A1")
        self.assertEqual(result["application_number"], "20123456")
        self.assertEqual(result["application_date"], "2020-06-01")
        self.assertEqual(result["applicants"], ["Acme Corp", "Beta Ltda"])
        self.assertEqual(result["inventors"], ["Ada Lovelace"])
        self.assertEqual(result["ipc_classes"], ["G06F 1/00", "H04L 9/00"])
        self.assertEqual(result["abstract"], "Um widget de teste.")
        self.assertIn("/biblio", self.stub.calls[-1][0])

    def test_family_sucesso(self):
        result = patents.ops_family("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(len(result["members"]), 2)
        self.assertEqual(result["members"][1]["epodoc"], "US11234567B2")

    def test_legal_sucesso(self):
        result = patents.ops_legal("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(len(result["events"]), 2)
        self.assertEqual(result["events"][0]["code"], "PGFP")
        self.assertEqual(result["events"][0]["description"], "Pagamento de taxa")

    def test_sem_credenciais(self):
        with mock.patch.dict(os.environ, {"EPO_OPS_CLIENT_ID": "", "EPO_OPS_CLIENT_SECRET": ""}):
            result = patents.ops_search("ti=widget")
        self.assertFalse(result["ok"])
        self.assertIn("EPO_OPS_CLIENT_ID", result["error"])

    def test_sem_secret(self):
        with mock.patch.dict(os.environ, {"EPO_OPS_CLIENT_SECRET": ""}):
            result = patents.ops_biblio("EP3845678A1")
        self.assertFalse(result["ok"])
        self.assertIn("EPO_OPS_CLIENT_SECRET", result["error"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.ops_search("   ")

    def test_numero_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.ops_biblio("nao-e-patente")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.ops_search("ti=widget", limit=0)


class TestOpsNotFound(_PatentsTestCase):
    routes = {"https://ops.epo.org/3.2/auth/accesstoken": (
        200, {"access_token": "tok-test", "expires_in": 1200}, {},
    )}

    def test_biblio_404_vira_found_false(self):
        result = patents.ops_biblio("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_family_404_vira_found_false(self):
        result = patents.ops_family("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["members"], [])

    def test_legal_404_vira_found_false(self):
        result = patents.ops_legal("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["events"], [])

    def test_search_404_vira_zero_resultados(self):
        result = patents.ops_search("ti=widget")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["results"], [])


class TestOpsRateLimit(_PatentsTestCase):
    routes = {"https://ops.epo.org/3.2/": lambda url: (
        (200, {"access_token": "tok-test", "expires_in": 1200}, {})
        if url.endswith("/auth/accesstoken") else
        (429, None, {"retry-after": "30"})
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = patents.ops_search("ti=widget")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


class TestOpsInvalidJson(_PatentsTestCase):
    routes = {"https://ops.epo.org/3.2/": lambda url: (
        (200, {"access_token": "tok-test", "expires_in": 1200}, {})
        if url.endswith("/auth/accesstoken") else
        (200, b"isto nao e json", {})
    )}

    def test_json_invalido_nao_levanta(self):
        result = patents.ops_search("ti=widget")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- USPTO Open Data Portal -------------------------------------------------

class TestUspto(_PatentsTestCase):
    routes = {"https://developer.uspto.gov/api/v1/patent/search": (
        200, USPTO_PAYLOAD, {},
    )}

    def test_search_sucesso(self):
        result = patents.uspto_search("widget", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "uspto")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["results"][0]["patent_number"], "11234567")
        self.assertEqual(result["results"][0]["title"], "Test Widget")
        self.assertEqual(result["results"][0]["inventors"], ["Ada Lovelace"])
        self.assertEqual(result["results"][0]["assignees"], ["Acme Corp"])
        self.assertIn("limit=5", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("developer.uspto.gov", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["X-Api-Key"], "test-uspto-key")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"USPTO_API_KEY": ""}):
            result = patents.uspto_search("widget")
        self.assertFalse(result["ok"])
        self.assertIn("USPTO_API_KEY", result["error"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.uspto_search("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.uspto_search("widget", limit=101)


class TestUsptoHttpError(_PatentsTestCase):
    routes = {"https://developer.uspto.gov/api/v1/patent/search": (
        500, {"error": "boom"}, {},
    )}

    def test_500_nao_levanta(self):
        result = patents.uspto_search("widget")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class TestUsptoNotFound(_PatentsTestCase):
    routes = {}

    def test_404_vira_erro_com_orientacao(self):
        result = patents.uspto_search("widget")
        self.assertFalse(result["ok"])
        self.assertIn("developer.uspto.gov", result["error"])


# --- Espacenet --------------------------------------------------------------

class TestEspacenetUrl(unittest.TestCase):
    def test_search_url_sucesso_sem_rede(self):
        result = patents.espacenet_search_url("solar panel")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "espacenet")
        self.assertEqual(
            result["search_url"],
            "https://worldwide.espacenet.com/patent/search?q=solar%20panel",
        )
        self.assertIn("sem API própria", result["note"])

    def test_search_url_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.espacenet_search_url("   ")


class TestEspacenetSearch(_PatentsTestCase):
    routes = {"https://ops.epo.org/3.2/": _ops_dispatch}

    def test_search_via_ops(self):
        result = patents.espacenet_search("ti=widget")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "espacenet")
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["results"]), 2)
        self.assertIn("OPS", result["note"])

    def test_sem_credenciais_ops(self):
        with mock.patch.dict(os.environ, {"EPO_OPS_CLIENT_ID": "", "EPO_OPS_CLIENT_SECRET": ""}):
            result = patents.espacenet_search("ti=widget")
        self.assertFalse(result["ok"])
        self.assertEqual(result["source"], "espacenet")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.espacenet_search("")


# --- Google Patents --------------------------------------------------------

class TestGooglePatents(unittest.TestCase):
    def test_search_url_sucesso_sem_rede(self):
        result = patents.google_patents_search_url("solar panel")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "google_patents")
        self.assertEqual(result["search_url"], "https://patents.google.com/?q=solar%20panel")

    def test_patent_url_sucesso(self):
        result = patents.google_patents_patent_url("EP3845678A1")
        self.assertTrue(result["ok"])
        self.assertEqual(
            result["patent_url"], "https://patents.google.com/patent/EP3845678A1/en",
        )

    def test_patent_url_normaliza(self):
        result = patents.google_patents_patent_url("us11234567b2")
        self.assertEqual(
            result["patent_url"], "https://patents.google.com/patent/US11234567B2/en",
        )

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.google_patents_search_url("")

    def test_numero_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.google_patents_patent_url("xyz")


# --- WIPO PATENTSCOPE -------------------------------------------------------

class TestPatentscope(unittest.TestCase):
    def test_search_url_sucesso_sem_rede(self):
        result = patents.patentscope_search_url("solar panel")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "patentscope")
        self.assertEqual(
            result["search_url"],
            "https://patentscope.wipo.int/search/en/result.jsf?query=solar%20panel",
        )
        self.assertIn("API paga", result["note"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.patentscope_search_url("   ")


# --- Lens.org ---------------------------------------------------------------

class TestLens(_PatentsTestCase):
    routes = {
        "https://api.lens.org/patent/search": (200, LENS_PATENT_PAYLOAD, {}),
        "https://api.lens.org/scholarly/search": (200, LENS_SCHOLAR_PAYLOAD, {}),
    }

    def test_patent_search_sucesso(self):
        result = patents.lens_patent_search("widget", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "lens")
        self.assertEqual(result["total"], 1)
        item = result["results"][0]
        self.assertEqual(item["lens_id"], "001-1")
        self.assertEqual(item["title"], "Test Widget")
        self.assertEqual(item["applicants"], ["Acme Corp"])
        self.assertEqual(item["inventors"], ["Ada Lovelace"])
        self.assertEqual(item["jurisdiction"], "EP")
        self.assertEqual(item["cited_by_patent_count"], 3)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.lens.org", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-lens-key")
        body = json.loads(kwargs["body"])
        self.assertEqual(body["size"], 5)
        self.assertEqual(body["query"]["bool"]["must"][0]["query_string"]["query"], "widget")

    def test_scholar_search_sucesso(self):
        result = patents.lens_scholar_search("widget")
        self.assertTrue(result["ok"])
        item = result["results"][0]
        self.assertEqual(item["title"], "Paper Teste")
        self.assertEqual(item["authors"], ["Ada Lovelace"])
        self.assertEqual(item["journal"], "Nature")
        self.assertEqual(item["cited_by_count"], 5)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"LENS_API_KEY": ""}):
            result = patents.lens_patent_search("widget")
        self.assertFalse(result["ok"])
        self.assertIn("LENS_API_KEY", result["error"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.lens_patent_search("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.lens_scholar_search("widget", limit=0)


class TestLensRateLimit(_PatentsTestCase):
    routes = {"https://api.lens.org/patent/search": (
        429, None, {"retry-after": "60"},
    )}

    def test_429_registra_retry_after(self):
        result = patents.lens_patent_search("widget")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")


class TestLensInvalidJson(_PatentsTestCase):
    routes = {"https://api.lens.org/scholarly/search": (200, b"nao-json", {})}

    def test_json_invalido_nao_levanta(self):
        result = patents.lens_scholar_search("widget")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- USPTO PEDS -------------------------------------------------------------

class TestPeds(_PatentsTestCase):
    routes = {"https://ped.uspto.gov/api/queries": (200, PEDS_PAYLOAD, {})}

    def test_search_sucesso(self):
        result = patents.peds_search("IN/lovelace")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "peds")
        self.assertEqual(result["total"], 1)
        app = result["applications"][0]
        self.assertEqual(app["application_number"], "15777027")
        self.assertEqual(app["patent_number"], "11234567")
        self.assertEqual(app["status"], "Patented")
        self.assertEqual(app["inventors"], ["Ada Lovelace"])
        url, kwargs = self.stub.calls[-1]
        self.assertIn("ped.uspto.gov", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        body = json.loads(kwargs["body"])
        self.assertEqual(body["searchText"], "IN/lovelace")
        self.assertEqual(body["rows"], 10)

    def test_application_sucesso(self):
        result = patents.peds_application("15/777,027")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["application_number"], "15777027")
        self.assertEqual(result["patent_number"], "11234567")
        self.assertEqual(result["status"], "Patented")
        body = json.loads(self.stub.calls[-1][1]["body"])
        self.assertEqual(body["searchText"], "AN/15777027")
        self.assertEqual(body["rows"], 1)

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            patents.peds_search("   ")

    def test_numero_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.peds_application("ABC")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            patents.peds_search("IN/lovelace", limit=200)


class TestPedsNotFound(_PatentsTestCase):
    routes = {"https://ped.uspto.gov/api/queries": (
        200, {"queryResults": {"searchResponse": {"response": {"numFound": 0, "docs": []}}}}, {},
    )}

    def test_application_inexistente_vira_found_false(self):
        result = patents.peds_application("15777027")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_search_sem_resultados(self):
        result = patents.peds_search("IN/ninguem")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["applications"], [])


class TestPedsHttpError(_PatentsTestCase):
    routes = {"https://ped.uspto.gov/api/queries": (403, {"error": "denied"}, {})}

    def test_403_nao_levanta(self):
        result = patents.peds_search("IN/lovelace")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


class TestPedsInvalidJson(_PatentsTestCase):
    routes = {"https://ped.uspto.gov/api/queries": (200, b"nao-json", {})}

    def test_json_invalido_nao_levanta(self):
        result = patents.peds_search("IN/lovelace")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in patents.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(patents.__all__))
        self.assertEqual(len(patents.SOURCES), 7)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in patents.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(patents, name)), name)

    def test_not_linked_vazio_todas_ligadas(self):
        self.assertEqual(patents.NOT_LINKED, {})

    def test_fontes_com_e_sem_chave(self):
        for key in ("epo_ops", "uspto", "lens"):
            self.assertTrue(patents.SOURCES[key]["needs_key"], key)
        for key in ("espacenet", "google_patents", "patentscope", "peds"):
            self.assertFalse(patents.SOURCES[key]["needs_key"], key)


if __name__ == "__main__":
    unittest.main()
