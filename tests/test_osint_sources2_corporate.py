"""Testes dos conectores OSINT de empresas e registros — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_corporate.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_corporate as corporate
from garbage_intel.net import FetchResult

OO_ENTITY_ID = "5457047613357657206"
ALEPH_ENTITY_ID = "123e4567-e89b-12d3-a456-426614174000"
CVR_NUMBER = "24256790"

ALL_KEYS = {
    "ALEPH_API_KEY": "test-aleph-key",
    "CVR_USERNAME": "test-cvr-user",
    "CVR_PASSWORD": "test-cvr-pass",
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


class _CorporateTestCase(unittest.TestCase):
    """Base: instala o stub, as credenciais e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = corporate.FETCH
        self.stub = _StubFetch(self.routes)
        corporate.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        corporate.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_cvr_numero_valido(self):
        self.assertEqual(corporate._require_cvr_number("24256790"), "24256790")

    def test_cvr_numero_invalido(self):
        for bad in ("1234567", "123456789", "2425679a", "", "  "):
            with self.assertRaises(ValidationError, msg=bad):
                corporate._require_cvr_number(bad)

    def test_entity_id_valido(self):
        self.assertEqual(corporate._require_entity_id(OO_ENTITY_ID), OO_ENTITY_ID)

    def test_entity_id_invalido(self):
        for bad in ("", "  ", "id com espaço", "id/slash"):
            with self.assertRaises(ValidationError, msg=bad):
                corporate._require_entity_id(bad)

    def test_cvr_current_vigente(self):
        entries = [
            {"navn": "Antigo A/S", "gyldigFra": "2000-01-01", "gyldigTil": "2020-01-01"},
            {"navn": "Novo A/S", "gyldigFra": "2020-01-02", "gyldigTil": None},
        ]
        self.assertEqual(corporate._cvr_current(entries, "navn"), "Novo A/S")

    def test_cvr_current_sem_vigente_usa_ultimo(self):
        entries = [
            {"navn": "Primeiro", "gyldigFra": "2000-01-01", "gyldigTil": "2010-01-01"},
            {"navn": "Último", "gyldigFra": "2010-01-02", "gyldigTil": "2020-01-01"},
        ]
        self.assertEqual(corporate._cvr_current(entries, "navn"), "Último")

    def test_cvr_current_vazio(self):
        self.assertIsNone(corporate._cvr_current([], "navn"))
        self.assertIsNone(corporate._cvr_current(None, "navn"))


# --- OpenOwnership ----------------------------------------------------------

def _oo_search_dispatch(url: str):
    return 200, {
        "total": 2,
        "results": [
            {"id": OO_ENTITY_ID, "name": "BP P.L.C.", "type": "Entity",
             "jurisdiction": "GB", "source": "uk-psc-register"},
            {"id": "987654321", "name": "BP Exploration", "type": "Entity",
             "jurisdiction": "GB"},
        ],
    }, {}


def _oo_entity_dispatch(url: str):
    return 200, {
        "entity_statement": {
            "name": "BP P.L.C.",
            "type": "registeredEntity",
            "jurisdiction": "GB",
            "identifiers": [
                {"scheme": "GB-COH", "id": "00102498"},
                {"scheme": "LEI", "id": "213800DN9C3P7Y2P8C3"},
            ],
        },
        "ownership_or_control_statements": [
            {
                "statement_id": "stmt-1",
                "interested_party": {
                    "person": {"name": "Fulano de Tal", "type": "naturalPerson"},
                },
                "interests": [
                    {"type": "shareholding", "share": {"exact": 55}},
                    {"type": "voting-rights", "share": {"minimum": 50, "maximum": 75}},
                ],
            },
            {
                "statement_id": "stmt-2",
                "interested_party": {"name": "Holding X Ltd", "type": "legalEntity"},
                "interests": [{"type": "shareholding", "share": 25}],
            },
        ],
    }, {}


class TestOpenOwnership(_CorporateTestCase):
    routes = {
        "https://register.openownership.org/api/v0/search": _oo_search_dispatch,
        "https://register.openownership.org/api/v0/entities/": _oo_entity_dispatch,
    }

    def test_search_sucesso(self):
        result = corporate.openownership_search("BP")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openownership")
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["results"]), 2)
        self.assertEqual(result["results"][0]["name"], "BP P.L.C.")
        self.assertEqual(result["results"][0]["id"], OO_ENTITY_ID)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("register.openownership.org", kwargs["allowed_hosts"])
        self.assertIn("q=BP", url)

    def test_search_respeita_limite(self):
        result = corporate.openownership_search("BP", limit=1)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["results"]), 1)

    def test_entity_sucesso(self):
        result = corporate.openownership_entity(OO_ENTITY_ID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "BP P.L.C.")
        self.assertEqual(result["jurisdiction"], "GB")
        self.assertEqual(len(result["identifiers"]), 2)
        self.assertEqual(result["identifiers"][0]["scheme"], "GB-COH")
        owners = result["owners"]
        self.assertEqual(len(owners), 2)
        self.assertEqual(owners[0]["name"], "Fulano de Tal")
        self.assertEqual(owners[0]["interests"][0]["share"], 55)
        self.assertEqual(owners[0]["interests"][1]["share"],
                         {"minimum": 50, "maximum": 75})
        self.assertEqual(owners[1]["name"], "Holding X Ltd")
        self.assertEqual(owners[1]["interests"][0]["share"], 25)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("register.openownership.org", kwargs["allowed_hosts"])
        self.assertIn(OO_ENTITY_ID, url)

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.openownership_search("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.openownership_search("BP", limit=0)

    def test_entity_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.openownership_entity("id inválido!")


class TestOpenOwnershipNotFound(_CorporateTestCase):
    routes = {}

    def test_search_404_vira_lista_vazia(self):
        result = corporate.openownership_search("Inexistente")
        self.assertTrue(result["ok"])
        self.assertEqual(result["results"], [])

    def test_entity_404_vira_found_false(self):
        result = corporate.openownership_entity(OO_ENTITY_ID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestOpenOwnershipRateLimit(_CorporateTestCase):
    routes = {"https://register.openownership.org/api/v0/search": (
        429, {"error": "rate limited"},
        {"retry-after": "30", "x-ratelimit-remaining": "0"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = corporate.openownership_search("BP")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


class TestOpenOwnershipInvalidJson(_CorporateTestCase):
    routes = {"https://register.openownership.org/api/v0/search": (
        200, b"isto nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = corporate.openownership_search("BP")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


class TestOpenOwnershipHttpError(_CorporateTestCase):
    routes = {"https://register.openownership.org/api/v0/search": (
        500, {"error": "boom"}, {},
    )}

    def test_500_nao_levanta(self):
        result = corporate.openownership_search("BP")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- OCCRP Aleph ------------------------------------------------------------

def _aleph_search_dispatch(url: str):
    if "filter:schema=Company" in url:
        return 200, {
            "total": 1,
            "results": [
                {"id": ALEPH_ENTITY_ID, "schema": "Company",
                 "properties": {"name": ["Acme Corp"], "countries": ["GB"],
                                "jurisdiction": ["GB"]},
                 "collection": {"label": "UK Companies House"},
                 "score": 12.5},
            ],
        }, {}
    return 200, {
        "total": 2,
        "results": [
            {"id": ALEPH_ENTITY_ID, "schema": "Company",
             "properties": {"name": ["Acme Corp"], "countries": ["GB"]},
             "collection": {"label": "UK Companies House"}, "score": 12.5},
            {"id": "outro-id", "schema": "Person",
             "properties": {"name": ["Fulano de Tal"], "nationality": ["BR"]},
             "collection": {"label": "Leaks"}, "score": 8.0},
        ],
    }, {}


class TestAleph(_CorporateTestCase):
    routes = {
        "https://aleph.occrp.org/api/2/search": _aleph_search_dispatch,
        "https://aleph.occrp.org/api/2/entities/": (
            200, {"id": ALEPH_ENTITY_ID, "schema": "Company",
                  "properties": {"name": ["Acme Corp"], "countries": ["GB"],
                                 "incorporation_date": ["2001-05-04"]},
                  "collection": {"label": "UK Companies House"}}, {},
        ),
        "https://aleph.occrp.org/api/2/collections": (
            200, {"total": 2, "results": [
                {"id": "1", "foreign_id": "uk_companies",
                 "label": "UK Companies House", "category": "registry",
                 "count": 15000000, "summary": "Registro do Reino Unido"},
                {"id": "2", "label": "Offshore Leaks", "category": "leak",
                 "count": 800000},
            ]}, {},
        ),
    }

    def test_search_sucesso(self):
        result = corporate.aleph_search("Acme")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "aleph")
        self.assertEqual(result["total"], 2)
        self.assertEqual(len(result["results"]), 2)
        self.assertEqual(result["results"][0]["caption"], "Acme Corp")
        self.assertEqual(result["results"][0]["schema"], "Company")
        self.assertEqual(result["results"][0]["collection"], "UK Companies House")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("aleph.occrp.org", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "ApiKey test-aleph-key")
        self.assertIn("q=Acme", url)

    def test_search_com_schema(self):
        result = corporate.aleph_search("Acme", schema="Company")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["results"][0]["schema"], "Company")
        self.assertIn("filter:schema=Company", self.stub.calls[-1][0])

    def test_search_sem_chave_funciona(self):
        with mock.patch.dict(os.environ, {"ALEPH_API_KEY": ""}):
            result = corporate.aleph_search("Acme")
        self.assertTrue(result["ok"])
        _, kwargs = self.stub.calls[-1]
        self.assertNotIn("Authorization", kwargs["headers"])

    def test_entity_sucesso(self):
        result = corporate.aleph_entity(ALEPH_ENTITY_ID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["caption"], "Acme Corp")
        self.assertEqual(result["schema"], "Company")
        self.assertIn("incorporation_date", result["properties"])

    def test_collections_sucesso(self):
        result = corporate.aleph_collections()
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["collections"][0]["label"], "UK Companies House")
        self.assertEqual(result["collections"][0]["count"], 15000000)
        self.assertEqual(result["collections"][1]["category"], "leak")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("aleph.occrp.org", kwargs["allowed_hosts"])
        self.assertIn("limit=10", url)

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.aleph_search("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.aleph_collections(limit=101)

    def test_entity_id_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.aleph_entity("   ")


class TestAlephNotFound(_CorporateTestCase):
    routes = {}

    def test_search_404_vira_lista_vazia(self):
        result = corporate.aleph_search("Inexistente")
        self.assertTrue(result["ok"])
        self.assertEqual(result["results"], [])
        self.assertEqual(result["total"], 0)

    def test_entity_404_vira_found_false(self):
        result = corporate.aleph_entity(ALEPH_ENTITY_ID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestAlephForbidden(_CorporateTestCase):
    routes = {"https://aleph.occrp.org/api/2/search": (403, {"detail": "forbidden"}, {})}

    def test_403_nao_levanta(self):
        result = corporate.aleph_search("Acme")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


class TestAlephRateLimit(_CorporateTestCase):
    routes = {"https://aleph.occrp.org/api/2/search": (
        429, None, {"retry-after": "60"},
    )}

    def test_429_registra_retry_after(self):
        result = corporate.aleph_search("Acme")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")


# --- CVR (Dinamarca) --------------------------------------------------------

def _cvr_dispatch(url: str, body: bytes | None = None):
    # O stub não despacha pelo corpo; usa a URL (mesma para as duas funções).
    return 200, {
        "hits": {
            "total": {"value": 1, "relation": "eq"},
            "hits": [
                {"_source": {"Vrvirksomhed": {
                    "cvrNummer": CVR_NUMBER,
                    "navne": [
                        {"navn": "NOVO NORDISK A/S ANTIGO", "gyldigFra": "2000-01-01",
                         "gyldigTil": "2010-01-01"},
                        {"navn": "NOVO NORDISK A/S", "gyldigFra": "2010-01-02",
                         "gyldigTil": None},
                    ],
                    "virksomhedsform": [
                        {"virksomhedsformkode": "10", "langBeskrivelse": "Aktieselskab",
                         "gyldigFra": "2000-01-01", "gyldigTil": None},
                    ],
                    "hovedbranche": [
                        {"branchekode": "212000", "branchetekst": "Fremstilling af farmaceutiske præparater",
                         "gyldigFra": "2000-01-01", "gyldigTil": None},
                    ],
                    "beliggenhedsadresse": [
                        {"vejnavn": "Novo Allé", "husnummerFra": "1",
                         "postnummer": "2880", "postdistrikt": "Bagsværd",
                         "gyldigFra": "2000-01-01", "gyldigTil": None},
                    ],
                    "stiftelsesDato": "1923-02-16",
                    "virksomhedsstatus": "NORMAL",
                }}}
            ],
        },
    }, {}


def _cvr_empty_dispatch(url: str):
    return 200, {"hits": {"total": {"value": 0}, "hits": []}}, {}


class TestCvr(_CorporateTestCase):
    routes = {"http://distribution.virk.dk/cvr-permanent/virksomhed/_search": _cvr_dispatch}

    def test_search_sucesso(self):
        result = corporate.cvr_search("Novo Nordisk")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "cvr")
        self.assertEqual(len(result["companies"]), 1)
        company = result["companies"][0]
        self.assertEqual(company["cvr_number"], CVR_NUMBER)
        self.assertEqual(company["name"], "NOVO NORDISK A/S")
        self.assertEqual(company["legal_form"], "Aktieselskab")
        self.assertEqual(company["industry_code"], "212000")
        self.assertIn("Novo Allé 1", company["address"])
        self.assertIn("2880 Bagsværd", company["address"])
        self.assertEqual(company["start_date"], "1923-02-16")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("distribution.virk.dk", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        self.assertTrue(kwargs["allow_http"])
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/json")
        self.assertTrue(kwargs["headers"]["Authorization"].startswith("Basic "))
        body = json.loads(kwargs["body"])
        self.assertEqual(body["query"]["match"]["Vrvirksomhed.navne.navn"], "Novo Nordisk")
        self.assertEqual(body["size"], 10)

    def test_company_sucesso(self):
        result = corporate.cvr_company(CVR_NUMBER)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "NOVO NORDISK A/S")
        self.assertEqual(result["cvr_number"], CVR_NUMBER)
        url, kwargs = self.stub.calls[-1]
        body = json.loads(kwargs["body"])
        self.assertEqual(body["query"]["term"]["Vrvirksomhed.cvrNummer"], CVR_NUMBER)
        self.assertEqual(body["size"], 1)

    def test_sem_credenciais(self):
        with mock.patch.dict(os.environ, {"CVR_USERNAME": "", "CVR_PASSWORD": ""}):
            result = corporate.cvr_search("Novo Nordisk")
        self.assertFalse(result["ok"])
        self.assertIn("CVR_USERNAME", result["error"])
        self.assertEqual(len(self.stub.calls), 0)

    def test_nome_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.cvr_search("  ")

    def test_numero_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.cvr_company("1234567")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            corporate.cvr_search("Novo Nordisk", limit=0)


class TestCvrNotFound(_CorporateTestCase):
    routes = {"http://distribution.virk.dk/cvr-permanent/virksomhed/_search": _cvr_empty_dispatch}

    def test_company_inexistente_vira_found_false(self):
        result = corporate.cvr_company("99999999")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_search_sem_resultado(self):
        result = corporate.cvr_search("Empresa Inexistente Ltda")
        self.assertTrue(result["ok"])
        self.assertEqual(result["companies"], [])


class TestCvrUnauthorized(_CorporateTestCase):
    routes = {"http://distribution.virk.dk/cvr-permanent/virksomhed/_search": (
        401, {"error": "unauthorized"}, {},
    )}

    def test_401_nao_levanta(self):
        result = corporate.cvr_company(CVR_NUMBER)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 401)


class TestCvrInvalidJson(_CorporateTestCase):
    routes = {"http://distribution.virk.dk/cvr-permanent/virksomhed/_search": (
        200, b"nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = corporate.cvr_company(CVR_NUMBER)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in corporate.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(corporate.__all__))
        self.assertEqual(len(corporate.SOURCES), 3)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in corporate.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(corporate, name)), name)

    def test_fontes_sem_chave_e_com_chave_marcadas(self):
        self.assertFalse(corporate.SOURCES["openownership"]["needs_key"])
        self.assertFalse(corporate.SOURCES["aleph"]["needs_key"])
        self.assertTrue(corporate.SOURCES["cvr"]["needs_key"])

    def test_not_linked_e_dict(self):
        self.assertIsInstance(corporate.NOT_LINKED, dict)


if __name__ == "__main__":
    unittest.main()
