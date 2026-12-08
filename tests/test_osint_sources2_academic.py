"""Testes dos conectores OSINT acadêmicos e de acesso aberto — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_academic.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_academic as academic
from garbage_intel.net import FetchResult

DOI = "10.1101/2020.01.01.123456"
DOI2 = "10.1038/nature12373"
PMID = "12345678"
PMCID = "PMC1234567"
ARXIV_ID = "2101.00001"
ARXIV_OLD_ID = "hep-th/9901001"

ALL_KEYS = {
    "NCBI_API_KEY": "test-ncbi-key",
    "UNPAYWALL_EMAIL": "teste@example.com",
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


class _AcademicTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = academic.FETCH
        self.stub = _StubFetch(self.routes)
        academic.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        academic.FETCH = self._orig_fetch


# --- Fixtures ----------------------------------------------------------------

ARXIV_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>ArXiv Query: search_query=all:teste</title>
  <id>http://arxiv.org/api/test</id>
  <opensearch:totalResults xmlns:opensearch="http://a9.com/-/spec/opensearch/1.1/">2</opensearch:totalResults>
  <entry>
    <id>http://arxiv.org/abs/2101.00001v1</id>
    <updated>2021-01-01T00:00:00Z</updated>
    <published>2021-01-01T00:00:00Z</published>
    <title>Um preprint de teste</title>
    <summary>Resumo do preprint de teste.</summary>
    <author><name>Autor Teste</name></author>
    <author><name>Segunda Autora</name></author>
    <link href="http://arxiv.org/abs/2101.00001v1" rel="alternate" type="text/html"/>
    <link title="pdf" href="http://arxiv.org/pdf/2101.00001v1" rel="related" type="application/pdf"/>
    <arxiv:primary_category xmlns:arxiv="http://arxiv.org/schemas/atom" term="cs.AI" scheme="http://arxiv.org/schemas/atom"/>
    <category term="cs.AI" scheme="http://arxiv.org/schemas/atom"/>
    <category term="cs.LG" scheme="http://arxiv.org/schemas/atom"/>
    <arxiv:doi xmlns:arxiv="http://arxiv.org/schemas/atom">10.48550/arXiv.2101.00001</arxiv:doi>
  </entry>
</feed>"""

ARXIV_EMPTY_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <opensearch:totalResults xmlns:opensearch="http://a9.com/-/spec/opensearch/1.1/">0</opensearch:totalResults>
</feed>"""


def _arxiv_dispatch(url: str):
    if "id_list=" in url:
        if "9901001" in url:
            return 200, ARXIV_EMPTY_FEED.encode(), {}
        return 200, ARXIV_FEED.encode(), {}
    return 200, ARXIV_FEED.encode(), {}


def _pubmed_dispatch(url: str):
    if "esearch.fcgi" in url:
        return 200, {"esearchresult": {"count": "1", "idlist": [PMID]}}, {}
    if "esummary.fcgi" in url:
        return 200, {"result": {"uids": [PMID], PMID: {
            "title": "Artigo biomédico de teste",
            "authors": [{"name": "Silva J"}, {"name": "Souza M"}],
            "source": "Nature", "fulljournalname": "Nature",
            "pubdate": "2020 Jan 1", "volume": "577", "issue": "7790",
            "pages": "123-130",
            "articleids": [{"idtype": "doi", "value": DOI2},
                           {"idtype": "pmc", "value": PMCID}]}}}, {}
    if "efetch.fcgi" in url:
        return 200, "Resumo do artigo biomédico de teste.\n\nSegunda linha.".encode(), {}
    return 404, None, {}


EUROPEPMC_RECORD = {
    "id": "12345678", "pmid": PMID, "pmcid": PMCID, "doi": DOI2,
    "title": "Artigo do Europe PMC",
    "authorString": "Silva J, Souza M",
    "journalInfo": {"journal": {"title": "Nature",
                                "medlineAbbreviation": "Nature"},
                    "yearOfPublication": 2020, "volume": "577",
                    "issue": "7790", "pages": "123-130"},
    "abstractText": "Resumo do Europe PMC.",
    "isOpenAccess": "Y", "citedByCount": 42,
    "firstPublicDate": "2020-01-01",
}

EUROPEPMC_SEARCH = {"resultList": {"hitCount": 1, "result": [EUROPEPMC_RECORD]}}
EUROPEPMC_EMPTY = {"resultList": {"hitCount": 0, "result": []}}


def _europepmc_dispatch(url: str):
    if "/fullTextXML" in url:
        return 200, b"<article><body><p>Texto integral de teste.</p></body></article>", {}
    if "99999999" in url or "PMC9999999" in url:
        return 200, EUROPEPMC_EMPTY, {}
    return 200, EUROPEPMC_SEARCH, {}


UNPAYWALL_RECORD = {
    "doi": DOI2, "title": "Artigo de acesso aberto", "genre": "journal-article",
    "published_date": "2020-01-01", "journal_name": "Nature",
    "publisher": "Springer Nature", "is_oa": True,
    "best_oa_location": {"url_for_pdf": "https://example.com/artigo.pdf",
                         "url_for_landing_page": "https://example.com/artigo",
                         "license": "cc-by"},
    "oa_locations": [{"url": "https://example.com/artigo.pdf",
                      "url_for_pdf": "https://example.com/artigo.pdf",
                      "url_for_landing_page": "https://example.com/artigo",
                      "host_type": "publisher", "license": "cc-by",
                      "version": "publishedVersion"}],
}

DOAJ_RECORD = {
    "id": "abc123",
    "bibjson": {
        "title": "Artigo OA de teste",
        "author": [{"name": "Silva J"}, {"name": "Souza M"}],
        "journal": {"title": "Revista de Teste", "issns": ["1234-5678"],
                    "volume": "10", "number": "2"},
        "year": "2021", "month": "3",
        "abstract": "Resumo do artigo OA.",
        "keywords": ["teste", "acesso aberto"],
        "identifier": [{"type": "doi", "id": DOI2}],
        "link": [{"type": "fulltext", "url": "https://example.com/fulltext"}],
        "subject": [{"term": "Ciência"}],
    },
}

OPENAIRE_PRODUCT = {
    "metadata": {"oaf:entity": {"oaf:result": {
        "title": {"$": "Publicação do OpenAIRE"},
        "creator": [{"$": "Silva J"}, {"$": "Souza M"}],
        "dateofacceptance": {"$": "2020-01-01"},
        "description": {"$": "Descrição do produto."},
        "resulttype": {"$": "publication"},
        "language": {"$": "en"},
        "publisher": {"$": "Editora Teste"},
        "pid": [{"@classname": "doi", "$": DOI2}],
        "bestaccessright": {"$": "openAccess"},
    }}}
}

OPENAIRE_SEARCH = {"response": {"header": {"total": "1"},
                                "results": {"result": [OPENAIRE_PRODUCT]}}}

DATACITE_RECORD = {
    "id": DOI2, "type": "dois",
    "attributes": {
        "doi": DOI2,
        "titles": [{"title": "Dataset de teste"}],
        "creators": [{"name": "Silva, João"},
                     {"givenName": "Maria", "familyName": "Souza"}],
        "publisher": "Zenodo", "publicationYear": 2021,
        "types": {"resourceType": "Dataset", "resourceTypeGeneral": "Dataset"},
        "url": "https://doi.org/10.1038/nature12373",
        "descriptions": [{"description": "Descrição do dataset."}],
        "subjects": [{"subject": "Biologia"}],
        "version": "1.0",
    },
}

OPENCITATIONS_CITATION = [{
    "oci": "oci:0612345678-0612345679",
    "citing": "10.9999/citante", "cited": DOI2,
    "creation": "2021-02-01", "timespan": "P1Y",
    "journal_sc": "yes", "author_sc": "no",
}]

OPENCITATIONS_META = [{
    "doi": DOI2, "title": "Artigo citado", "author": "Silva J; Souza M",
    "pub_date": "2020-01-01", "venue": "Nature [123]",
    "volume": "577", "issue": "7790", "page": "123-130",
    "type": "journal article", "publisher": "Springer Nature",
    "editor": "Editor Teste",
}]

ZENODO_RECORD = {
    "id": 12345, "doi": DOI2,
    "metadata": {
        "title": "Registro do Zenodo",
        "creators": [{"name": "Silva, João"}],
        "publication_date": "2021-05-01",
        "resource_type": {"type": "dataset", "subtype": "tabular"},
        "description": "Descrição do registro.",
        "access_right": "open",
        "license": {"id": "cc-by-4.0"},
        "keywords": ["teste"],
    },
    "links": {"html": "https://zenodo.org/records/12345",
              "doi": "https://doi.org/10.1038/nature12373"},
    "files": [{"key": "dados.csv", "size": 1024, "checksum": "md5:abc",
               "links": {"self": "https://zenodo.org/api/files/x/dados.csv"}}],
}

ZENODO_SEARCH = {"hits": {"total": 1, "hits": [ZENODO_RECORD]}}

BIORXIV_RECORD = {
    "doi": DOI, "title": "Preprint de biologia",
    "authors": "Silva J; Souza M",
    "author_corresponding": "Silva J",
    "date": "2020-01-01", "category": "genomics", "type": "new",
    "abstract": "Resumo do preprint de biologia.",
    "published": "2020-01-02", "server": "biorxiv",
    "version": "1", "license": "cc_by",
}

BIORXIV_BY_DOI = {"collection": [BIORXIV_RECORD], "messages": []}
BIORXIV_BY_DATE = {"collection": [BIORXIV_RECORD, dict(BIORXIV_RECORD,
                                       doi="10.1101/2020.01.02.654321")],
                   "messages": []}


def _biorxiv_dispatch(url: str):
    if "10.1101" in url:
        return 200, BIORXIV_BY_DOI, {}
    return 200, BIORXIV_BY_DATE, {}


# --- arXiv -------------------------------------------------------------------

class TestArxiv(_AcademicTestCase):
    routes = {"https://export.arxiv.org/api/query": _arxiv_dispatch}

    def test_search_sucesso(self):
        result = academic.arxiv_search("machine learning", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "arxiv")
        self.assertEqual(result["total_results"], 2)
        self.assertEqual(len(result["results"]), 1)
        entry = result["results"][0]
        self.assertEqual(entry["title"], "Um preprint de teste")
        self.assertEqual(entry["arxiv_id"], "2101.00001v1")
        self.assertEqual(entry["authors"], ["Autor Teste", "Segunda Autora"])
        self.assertEqual(entry["categories"], ["cs.AI", "cs.LG"])
        self.assertEqual(entry["primary_category"], "cs.AI")
        self.assertEqual(entry["pdf_url"], "http://arxiv.org/pdf/2101.00001v1")
        self.assertEqual(entry["doi"], "10.48550/arXiv.2101.00001")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("export.arxiv.org", kwargs["allowed_hosts"])
        self.assertIn("search_query=all%3Amachine%20learning", self.stub.calls[-1][0])

    def test_by_id_sucesso(self):
        result = academic.arxiv_by_id(ARXIV_ID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Um preprint de teste")
        self.assertIn("id_list=2101.00001", self.stub.calls[-1][0])

    def test_by_id_antigo_sem_resultado(self):
        result = academic.arxiv_by_id(ARXIV_OLD_ID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_by_author_sucesso(self):
        result = academic.arxiv_by_author("Hinton, G")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["results"]), 1)
        self.assertIn("au%3A", self.stub.calls[-1][0])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.arxiv_search("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.arxiv_search("teste", limit=0)
        with self.assertRaises(ValidationError):
            academic.arxiv_search("teste", limit=101)

    def test_sort_by_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.arxiv_search("teste", sort_by="aleatorio")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.arxiv_by_id("nao-e-id")
        with self.assertRaises(ValidationError):
            academic.arxiv_by_id("21.1")


class TestArxivRateLimit(_AcademicTestCase):
    routes = {"https://export.arxiv.org/api/query": (
        429, None, {"retry-after": "3"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = academic.arxiv_search("teste")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "3")
        self.assertEqual(result["status"], 429)


class TestArxivInvalidXml(_AcademicTestCase):
    routes = {"https://export.arxiv.org/api/query": (
        200, b"isto nao e xml", {},
    )}

    def test_xml_invalido_nao_levanta(self):
        result = academic.arxiv_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("XML", result["error"])


# --- PubMed ------------------------------------------------------------------

class TestPubmed(_AcademicTestCase):
    routes = {"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/": _pubmed_dispatch}

    def test_search_sucesso(self):
        result = academic.pubmed_search("cancer", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "pubmed")
        self.assertEqual(result["total_results"], 1)
        self.assertEqual(len(result["results"]), 1)
        article = result["results"][0]
        self.assertEqual(article["pmid"], PMID)
        self.assertEqual(article["title"], "Artigo biomédico de teste")
        self.assertEqual(article["authors"], ["Silva J", "Souza M"])
        self.assertEqual(article["journal"], "Nature")
        self.assertEqual(article["doi"], DOI2)
        self.assertEqual(article["pmcid"], PMCID)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("eutils.ncbi.nlm.nih.gov", kwargs["allowed_hosts"])
        # chave opcional do NCBI vai na query quando configurada
        self.assertIn("api_key=test-ncbi-key", self.stub.calls[0][0])

    def test_summary_sucesso(self):
        result = academic.pubmed_summary(PMID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["volume"], "577")
        self.assertEqual(result["pages"], "123-130")

    def test_abstract_sucesso(self):
        result = academic.pubmed_abstract(PMID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertIn("Resumo do artigo", result["abstract"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.pubmed_search("")

    def test_pmid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.pubmed_summary("abc")
        with self.assertRaises(ValidationError):
            academic.pubmed_abstract("12.5")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.pubmed_search("teste", limit=200)


class TestPubmedNotFound(_AcademicTestCase):
    routes = {"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi": (
        200, {"result": {"uids": []}}, {},
    )}

    def test_summary_sem_resultado_vira_found_false(self):
        result = academic.pubmed_summary("99999999")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestPubmedHttpError(_AcademicTestCase):
    routes = {"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/": (
        500, {"error": "boom"}, {},
    )}

    def test_500_nao_levanta(self):
        result = academic.pubmed_search("teste")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Europe PMC --------------------------------------------------------------

class TestEuropePmc(_AcademicTestCase):
    routes = {"https://www.ebi.ac.uk/europepmc/webservices/rest": _europepmc_dispatch}

    def test_search_sucesso(self):
        result = academic.europepmc_search("cancer", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "europepmc")
        self.assertEqual(result["total_results"], 1)
        record = result["results"][0]
        self.assertEqual(record["title"], "Artigo do Europe PMC")
        self.assertEqual(record["pmcid"], PMCID)
        self.assertEqual(record["year"], 2020)
        self.assertTrue(record["is_open_access"])
        self.assertEqual(record["cited_by_count"], 42)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.ebi.ac.uk", kwargs["allowed_hosts"])

    def test_article_por_pmid(self):
        result = academic.europepmc_article(PMID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["doi"], DOI2)

    def test_article_por_pmcid(self):
        result = academic.europepmc_article(PMCID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])

    def test_article_inexistente(self):
        result = academic.europepmc_article("99999999")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_fulltext_sucesso(self):
        result = academic.europepmc_fulltext(PMCID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertIn("Texto integral de teste", result["full_text_xml"])
        self.assertEqual(result["full_text_length"], len(result["full_text_xml"]))

    def test_identificador_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.europepmc_article("nem-pmid-nem-pmcid")
        with self.assertRaises(ValidationError):
            academic.europepmc_fulltext("12345678")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.europepmc_search("   ")


class TestEuropePmcNotFound(_AcademicTestCase):
    routes = {}

    def test_404_fulltext_vira_found_false(self):
        result = academic.europepmc_fulltext(PMCID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Unpaywall ---------------------------------------------------------------

class TestUnpaywall(_AcademicTestCase):
    routes = {"https://api.unpaywall.org/v2/": (200, UNPAYWALL_RECORD, {})}

    def test_by_doi_sucesso(self):
        result = academic.unpaywall_by_doi(DOI2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "unpaywall")
        self.assertTrue(result["is_oa"])
        self.assertEqual(result["best_oa_url"], "https://example.com/artigo.pdf")
        self.assertEqual(result["best_oa_license"], "cc-by")
        self.assertEqual(len(result["oa_locations"]), 1)
        self.assertEqual(result["oa_locations"][0]["host_type"], "publisher")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.unpaywall.org", kwargs["allowed_hosts"])
        self.assertIn("email=teste%40example.com", url)

    def test_email_por_parametro(self):
        result = academic.unpaywall_by_doi(DOI2, email="outro@example.com")
        self.assertTrue(result["ok"])
        self.assertIn("email=outro%40example.com", self.stub.calls[-1][0])

    def test_sem_email(self):
        with mock.patch.dict(os.environ, {"UNPAYWALL_EMAIL": ""}):
            result = academic.unpaywall_by_doi(DOI2)
        self.assertFalse(result["ok"])
        self.assertIn("UNPAYWALL_EMAIL", result["error"])

    def test_doi_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.unpaywall_by_doi("nao-e-doi")

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.unpaywall_by_doi(DOI2, email="sem-arroba")


class TestUnpaywallNotFound(_AcademicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = academic.unpaywall_by_doi(DOI2)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertFalse(result["is_oa"])


# --- DOAJ --------------------------------------------------------------------

class TestDoaj(_AcademicTestCase):
    routes = {
        "https://doaj.org/api/search/articles/": (
            200, {"total": 1, "results": [DOAJ_RECORD]}, {},
        ),
        "https://doaj.org/api/articles/": (200, DOAJ_RECORD, {}),
    }

    def test_search_sucesso(self):
        result = academic.doaj_search("open access", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "doaj")
        self.assertEqual(result["total_results"], 1)
        record = result["results"][0]
        self.assertEqual(record["title"], "Artigo OA de teste")
        self.assertEqual(record["authors"], ["Silva J", "Souza M"])
        self.assertEqual(record["doi"], DOI2)
        self.assertEqual(record["fulltext_url"], "https://example.com/fulltext")
        self.assertEqual(record["year"], 2021)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("doaj.org", kwargs["allowed_hosts"])

    def test_article_sucesso(self):
        result = academic.doaj_article("abc123")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["journal_title"], "Revista de Teste")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.doaj_search("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.doaj_search("teste", limit=0)


class TestDoajInvalidJson(_AcademicTestCase):
    routes = {"https://doaj.org/api/search/articles/": (
        200, b"isto nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = academic.doaj_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


class TestDoajNotFound(_AcademicTestCase):
    routes = {}

    def test_404_article_vira_found_false(self):
        result = academic.doaj_article("inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- OpenAIRE ----------------------------------------------------------------

class TestOpenaire(_AcademicTestCase):
    routes = {
        "https://api.openaire.eu/search/researchProducts": (200, OPENAIRE_SEARCH, {}),
        "https://api.openaire.eu/search/projects": (200, OPENAIRE_SEARCH, {}),
    }

    def test_search_sucesso(self):
        result = academic.openaire_search("machine learning", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openaire")
        self.assertEqual(result["total_results"], 1)
        record = result["results"][0]
        self.assertEqual(record["title"], "Publicação do OpenAIRE")
        self.assertEqual(record["authors"], ["Silva J", "Souza M"])
        self.assertEqual(record["result_type"], "publication")
        self.assertEqual(record["identifiers"],
                         [{"type": "doi", "value": DOI2}])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.openaire.eu", kwargs["allowed_hosts"])

    def test_projects_search_sucesso(self):
        result = academic.openaire_projects_search("horizon europe")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["results"]), 1)
        self.assertIn("/projects?", self.stub.calls[-1][0])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.openaire_search("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.openaire_projects_search("teste", limit=101)


# --- DataCite ----------------------------------------------------------------

class TestDatacite(_AcademicTestCase):
    routes = {
        "https://api.datacite.org/dois/": (200, {"data": DATACITE_RECORD}, {}),
        "https://api.datacite.org/dois?": (
            200, {"data": [DATACITE_RECORD], "meta": {"total": 1}}, {},
        ),
    }

    def test_by_doi_sucesso(self):
        result = academic.datacite_by_doi(DOI2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "datacite")
        self.assertTrue(result["found"])
        self.assertEqual(result["titles"], ["Dataset de teste"])
        self.assertEqual(result["creators"], ["Silva, João", "Maria Souza"])
        self.assertEqual(result["resource_type_general"], "Dataset")
        self.assertEqual(result["publication_year"], 2021)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.datacite.org", kwargs["allowed_hosts"])

    def test_search_sucesso(self):
        result = academic.datacite_search("genomics", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["total_results"], 1)
        self.assertEqual(result["results"][0]["doi"], DOI2)

    def test_doi_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.datacite_by_doi("10.123")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.datacite_search("   ")


class TestDataciteNotFound(_AcademicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = academic.datacite_by_doi(DOI2)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- OpenCitations -----------------------------------------------------------

class TestOpencitations(_AcademicTestCase):
    routes = {
        "https://api.opencitations.net/index/api/v1/citations/": (
            200, OPENCITATIONS_CITATION, {},
        ),
        "https://api.opencitations.net/index/api/v1/references/": (
            200, OPENCITATIONS_CITATION, {},
        ),
        "https://api.opencitations.net/index/api/v1/metadata/": (
            200, OPENCITATIONS_META, {},
        ),
    }

    def test_citations_sucesso(self):
        result = academic.opencitations_citations(DOI2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "opencitations")
        self.assertTrue(result["found"])
        self.assertEqual(result["results"][0]["citing"], "10.9999/citante")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.opencitations.net", kwargs["allowed_hosts"])

    def test_references_sucesso(self):
        result = academic.opencitations_references(DOI2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["results"][0]["cited"], DOI2)

    def test_metadata_sucesso(self):
        result = academic.opencitations_metadata(DOI2)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Artigo citado")
        self.assertEqual(result["venue"], "Nature [123]")
        self.assertEqual(result["type"], "journal article")

    def test_doi_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.opencitations_citations("sem-doi")
        with self.assertRaises(ValidationError):
            academic.opencitations_references("10.1/x y")
        with self.assertRaises(ValidationError):
            academic.opencitations_metadata("")


class TestOpencitationsEmpty(_AcademicTestCase):
    routes = {"https://api.opencitations.net/index/api/v1/": (200, [], {})}

    def test_lista_vazia_vira_found_false(self):
        result = academic.opencitations_citations(DOI2)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["results"], [])
        meta = academic.opencitations_metadata(DOI2)
        self.assertTrue(meta["ok"])
        self.assertFalse(meta["found"])


# --- Zenodo ------------------------------------------------------------------

class TestZenodo(_AcademicTestCase):
    routes = {
        "https://zenodo.org/api/records?": (200, ZENODO_SEARCH, {}),
        "https://zenodo.org/api/records/": (200, ZENODO_RECORD, {}),
    }

    def test_search_sucesso(self):
        result = academic.zenodo_search("genomics", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "zenodo")
        self.assertEqual(result["total_results"], 1)
        record = result["results"][0]
        self.assertEqual(record["title"], "Registro do Zenodo")
        self.assertEqual(record["id"], 12345)
        self.assertEqual(record["resource_type"], "dataset")
        self.assertEqual(record["files"][0]["key"], "dados.csv")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("zenodo.org", kwargs["allowed_hosts"])

    def test_record_sucesso(self):
        result = academic.zenodo_record(12345)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["doi"], DOI2)
        self.assertEqual(result["license"], "cc-by-4.0")

    def test_record_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.zenodo_record(0)
        with self.assertRaises(ValidationError):
            academic.zenodo_record("12345")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            academic.zenodo_search("")


class TestZenodoNotFound(_AcademicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = academic.zenodo_record(99999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- bioRxiv -----------------------------------------------------------------

class TestBiorxiv(_AcademicTestCase):
    routes = {"https://api.biorxiv.org/details/biorxiv": _biorxiv_dispatch}

    def test_by_doi_sucesso(self):
        result = academic.biorxiv_by_doi(DOI)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "biorxiv")
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Preprint de biologia")
        self.assertEqual(result["category"], "genomics")
        self.assertEqual(result["server"], "biorxiv")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.biorxiv.org", kwargs["allowed_hosts"])
        self.assertIn("/details/biorxiv/10.1101/2020.01.01.123456/json",
                      self.stub.calls[-1][0])

    def test_by_date_sucesso(self):
        result = academic.biorxiv_by_date("2020-01-01", "2020-01-31", limit=1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["total_results"], 2)
        self.assertEqual(len(result["results"]), 1)
        self.assertEqual(result["results"][0]["doi"], DOI)

    def test_doi_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.biorxiv_by_doi("10.1101")

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            academic.biorxiv_by_date("01/01/2020", "2020-01-31")
        with self.assertRaises(ValidationError):
            academic.biorxiv_by_date("2020-02-30", "2020-03-01")

    def test_fim_antes_do_inicio_levanta(self):
        with self.assertRaises(ValidationError):
            academic.biorxiv_by_date("2020-02-01", "2020-01-01")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            academic.biorxiv_by_date("2020-01-01", "2020-01-31", limit=0)


class TestBiorxivNotFound(_AcademicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = academic.biorxiv_by_doi(DOI)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in academic.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(academic.__all__))
        self.assertEqual(len(academic.SOURCES), 10)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in academic.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(academic, name)), name)

    def test_nenhuma_fonte_precisa_de_chave(self):
        for key, source in academic.SOURCES.items():
            self.assertFalse(source["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(academic.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
