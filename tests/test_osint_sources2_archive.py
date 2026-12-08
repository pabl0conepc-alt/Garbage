"""Testes dos conectores OSINT de arquivos, bibliotecas e livros — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_archive.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_archive as archive
from garbage_intel.net import FetchResult

ALL_KEYS = {
    "EUROPEANA_API_KEY": "test-europeana-key",
    "TROVE_API_KEY": "test-trove-key",
    "DPLA_API_KEY": "test-dpla-key",
    "NARA_API_KEY": "test-nara-key",
}

GALLICA_XML = """<?xml version="1.0" encoding="UTF-8"?>
<srw:searchRetrieveResponse xmlns:srw="http://www.loc.gov/zing/srw/"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <srw:numberOfRecords>2</srw:numberOfRecords>
  <srw:records>
    <srw:record>
      <srw:recordData>
        <dc:title>Les Misérables</dc:title>
        <dc:creator>Victor Hugo</dc:creator>
        <dc:date>1862</dc:date>
        <dc:type>Text</dc:type>
        <dc:language>fre</dc:language>
        <dc:identifier>ark:/12148/bpt6k123456</dc:identifier>
      </srw:recordData>
    </srw:record>
    <srw:record>
      <srw:recordData>
        <dc:title>Notre-Dame de Paris</dc:title>
        <dc:creator>Victor Hugo</dc:creator>
        <dc:date>1831</dc:date>
        <dc:type>Text</dc:type>
        <dc:identifier>ark:/12148/bpt6k654321</dc:identifier>
      </srw:recordData>
    </srw:record>
  </srw:records>
</srw:searchRetrieveResponse>
"""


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
                    try:
                        status, payload, headers = response(url, **kwargs)
                    except TypeError:
                        status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _ArchiveTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = archive.FETCH
        self.stub = _StubFetch(self.routes)
        archive.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        archive.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_isbn_10_e_13_com_hifen(self):
        self.assertEqual(archive._require_isbn("0-306-40615-2"), "0306406152")
        self.assertEqual(archive._require_isbn("978-0-306-40615-7"), "9780306406157")
        self.assertEqual(archive._require_isbn("030640615X"), "030640615X")

    def test_isbn_invalido(self):
        for bad in ("", "123", "978030640615", "abcdefghij", 12345, None):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                archive._require_isbn(bad)

    def test_require_text_e_limit(self):
        with self.assertRaises(ValidationError):
            archive._require_text("   ", "query")
        with self.assertRaises(ValidationError):
            archive._require_limit(0)
        with self.assertRaises(ValidationError):
            archive._require_limit(101)
        with self.assertRaises(ValidationError):
            archive._require_limit(True)
        self.assertEqual(archive._require_limit(50), 50)

    def test_require_choice(self):
        self.assertEqual(
            archive._require_choice("BOOK", archive._TROVE_CATEGORIES, "category"),
            "book",
        )
        with self.assertRaises(ValidationError):
            archive._require_choice("revista", archive._TROVE_CATEGORIES, "category")

    def test_local_name_e_xml_text(self):
        import xml.etree.ElementTree as ET
        root = ET.fromstring(
            '<srw:root xmlns:srw="http://x/"><srw:title>Oi</srw:title></srw:root>'
        )
        self.assertEqual(archive._local_name("{http://x/}title"), "title")
        self.assertEqual(archive._xml_text(root, "title"), "Oi")
        self.assertIsNone(archive._xml_text(root, "creator"))


# --- Internet Archive -------------------------------------------------------

def _archive_dispatch(url: str):
    if "advancedsearch.php" in url:
        if "mediatype%3Atexts" in url or "mediatype:texts" in url:
            return 200, {"response": {"numFound": 1, "docs": [
                {"identifier": "testbook", "title": "Test Book",
                 "creator": "Tester", "mediatype": "texts", "year": "1900",
                 "description": "Um livro de teste", "downloads": 42,
                 "publicdate": "2020-01-01T00:00:00Z"},
            ]}}, {}
        return 200, {"response": {"numFound": 2, "docs": [
            {"identifier": "testbook", "title": "Test Book",
             "creator": "Tester", "mediatype": "texts", "year": "1900"},
            {"identifier": "testaudio", "title": "Test Audio",
             "creator": ["A", "B"], "mediatype": "audio", "year": "1950"},
        ]}}, {}
    if "/metadata/missing" in url:
        return 404, None, {}
    if "/metadata/testbook" in url:
        return 200, {"metadata": {"identifier": "testbook", "title": "Test Book",
                                  "creator": "Tester", "mediatype": "texts",
                                  "year": "1900", "licenseurl": "http://x/license",
                                  "uploader": "tester@example.org"},
                     "files": [{"name": "a.txt"}, {"name": "b.txt"}]}, {}
    return 404, None, {}


class TestInternetArchive(_ArchiveTestCase):
    routes = {"https://archive.org": _archive_dispatch}

    def test_search_ok(self):
        out = archive.archive_search("sherlock holmes", limit=2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "archive")
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["items"][0]["identifier"], "testbook")
        self.assertEqual(out["items"][0]["url"],
                         "https://archive.org/details/testbook")
        self.assertEqual(out["items"][1]["creator"], "A")

    def test_search_mediatype(self):
        out = archive.archive_search("book", mediatype="texts")
        self.assertTrue(out["ok"])
        self.assertEqual(out["items"][0]["downloads"], 42)
        self.assertEqual(out["items"][0]["mediatype"], "texts")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.archive_search("")
        with self.assertRaises(ValidationError):
            archive.archive_search("x", limit=0)
        with self.assertRaises(ValidationError):
            archive.archive_search("x", mediatype="revista")

    def test_metadata_ok(self):
        out = archive.archive_metadata("testbook")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Test Book")
        self.assertEqual(out["file_count"], 2)
        self.assertEqual(out["license"], "http://x/license")

    def test_metadata_nao_encontrado(self):
        out = archive.archive_metadata("missing")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])


class TestInternetArchiveErrors(_ArchiveTestCase):
    routes = {"https://archive.org": lambda url: (429, {"error": "slow down"},
                                                    {"Retry-After": "60"})}

    def test_rate_limit(self):
        out = archive.archive_search("x")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["status"], 429)
        self.assertEqual(out["retry_after"], "60")

    def test_json_invalido(self):
        self.stub.routes = {"https://archive.org": (200, b"nao-json{", {})}
        out = archive.archive_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])


# --- Open Library -----------------------------------------------------------

def _openlibrary_dispatch(url: str):
    if "/search/authors.json" in url:
        return 200, {"numFound": 1, "docs": [
            {"key": "/authors/OL1A", "name": "Victor Hugo",
             "top_work": "Les Misérables", "work_count": 120,
             "birth_date": "1802", "death_date": "1885"},
        ]}, {}
    if "/search.json" in url:
        return 200, {"numFound": 3, "docs": [
            {"key": "/works/OL1W", "title": "Les Misérables",
             "author_name": ["Victor Hugo"], "first_publish_year": 1862,
             "isbn": ["9780140444308"], "publisher": ["Penguin"],
             "language": ["fre"], "edition_count": 40, "cover_i": 123},
        ]}, {}
    if "/api/books" in url:
        if "ISBN:9780140444308" in url:
            return 200, {"ISBN:9780140444308": {
                "title": "Les Misérables",
                "authors": [{"name": "Victor Hugo"}],
                "publish_date": "1862",
                "publishers": [{"name": "Penguin"}],
                "number_of_pages": 1200,
                "cover": {"large": "http://covers.openlibrary.org/b/id/1-L.jpg"},
                "url": "https://openlibrary.org/books/OL1M",
            }}, {}
        return 200, {}, {}
    return 404, None, {}


class TestOpenLibrary(_ArchiveTestCase):
    routes = {"https://openlibrary.org": _openlibrary_dispatch}

    def test_search_books_ok(self):
        out = archive.openlibrary_search_books("les misérables", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 3)
        book = out["books"][0]
        self.assertEqual(book["title"], "Les Misérables")
        self.assertEqual(book["authors"], ["Victor Hugo"])
        self.assertEqual(book["first_publish_year"], 1862)
        self.assertEqual(book["isbns"], ["9780140444308"])
        self.assertEqual(book["cover_id"], 123)

    def test_search_authors_ok(self):
        out = archive.openlibrary_search_authors("victor hugo")
        self.assertTrue(out["ok"])
        author = out["authors"][0]
        self.assertEqual(author["name"], "Victor Hugo")
        self.assertEqual(author["top_work"], "Les Misérables")
        self.assertEqual(author["work_count"], 120)

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.openlibrary_search_books("")
        with self.assertRaises(ValidationError):
            archive.openlibrary_search_authors("x", limit=200)

    def test_book_by_isbn_ok(self):
        out = archive.openlibrary_book_by_isbn("978-0-14-044430-8")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Les Misérables")
        self.assertEqual(out["authors"], ["Victor Hugo"])
        self.assertEqual(out["number_of_pages"], 1200)
        self.assertEqual(out["cover_url"],
                         "http://covers.openlibrary.org/b/id/1-L.jpg")

    def test_book_by_isbn_nao_encontrado(self):
        out = archive.openlibrary_book_by_isbn("9780306406157")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_book_by_isbn_invalido(self):
        with self.assertRaises(ValidationError):
            archive.openlibrary_book_by_isbn("123")


class TestOpenLibraryErrors(_ArchiveTestCase):
    routes = {"https://openlibrary.org": lambda url: (403, {"error": "forbidden"}, {})}

    def test_403(self):
        out = archive.openlibrary_search_books("x")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)
        self.assertFalse(out["rate_limited"])


# --- Gutendex ---------------------------------------------------------------

def _gutendex_dispatch(url: str):
    if url.rstrip("/").endswith("/books/84"):
        return 200, {"id": 84, "title": "Frankenstein",
                     "authors": [{"name": "Shelley, Mary Wollstonecraft",
                                  "birth_year": 1797, "death_year": 1851}],
                     "languages": ["en"], "subjects": ["Horror"],
                     "bookshelves": ["Gothic Fiction"],
                     "download_count": 99999,
                     "formats": {"text/plain": "http://x/84.txt",
                                 "application/epub+zip": "http://x/84.epub"}}, {}
    if "/books/999999" in url:
        return 404, None, {}
    if "/books/" in url and "search=" in url:
        return 200, {"count": 2, "results": [
            {"id": 84, "title": "Frankenstein",
             "authors": [{"name": "Shelley, Mary Wollstonecraft",
                          "birth_year": 1797, "death_year": 1851}],
             "languages": ["en"], "subjects": [], "bookshelves": [],
             "download_count": 99999,
             "formats": {"text/plain": "http://x/84.txt"}},
            {"id": 11, "title": "Alice's Adventures in Wonderland",
             "authors": [{"name": "Carroll, Lewis", "birth_year": 1832,
                          "death_year": 1898}],
             "languages": ["en"], "subjects": [], "bookshelves": [],
             "download_count": 88888, "formats": {}},
        ]}, {}
    return 404, None, {}


class TestGutendex(_ArchiveTestCase):
    routes = {"https://gutendex.com": _gutendex_dispatch}

    def test_search_ok(self):
        out = archive.gutendex_search("frankenstein", limit=2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        book = out["books"][0]
        self.assertEqual(book["title"], "Frankenstein")
        self.assertEqual(book["authors"][0]["name"], "Shelley, Mary Wollstonecraft")
        self.assertEqual(book["authors"][0]["birth_year"], 1797)
        self.assertEqual(book["downloads"]["text/plain"], "http://x/84.txt")
        self.assertEqual(book["url"], "https://www.gutenberg.org/ebooks/84")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.gutendex_search("")
        with self.assertRaises(ValidationError):
            archive.gutendex_search("x", limit=33)

    def test_book_ok(self):
        out = archive.gutendex_book(84)
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Frankenstein")
        self.assertIn("Gothic Fiction", out["bookshelves"])

    def test_book_nao_encontrado(self):
        out = archive.gutendex_book(999999)
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_book_id_invalido(self):
        for bad in (0, -1, "84", True, 1_000_001):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                archive.gutendex_book(bad)

# --- Europeana --------------------------------------------------------------

def _europeana_dispatch(url: str):
    if "/search.json" in url:
        if "wskey=test-europeana-key" not in url:
            return 401, {"success": False, "error": "Invalid API key"}, {}
        if "qf=TYPE%3AIMAGE" in url or "qf=TYPE:IMAGE" in url:
            items = [{"id": "/9200338/SK_A_1", "title": ["Self-portrait"],
                      "dcCreator": ["Van Gogh"], "dataProvider": ["Rijksmuseum"],
                      "type": "IMAGE", "year": ["1887"],
                      "edmPreview": ["http://x/preview.jpg"],
                      "guid": "http://x/item/1"}]
            return 200, {"success": True, "itemsCount": 1, "totalResults": 1,
                         "items": items}, {}
        return 200, {"success": True, "itemsCount": 1, "totalResults": 1,
                     "items": [{"id": "/9200338/SK_A_1", "title": ["Self-portrait"],
                                "dcCreator": ["Van Gogh"],
                                "dataProvider": ["Rijksmuseum"],
                                "provider": ["Europeana"],
                                "type": "IMAGE", "year": ["1887"],
                                "rights": ["http://x/publicdomain"],
                                "edmPreview": ["http://x/preview.jpg"],
                                "guid": "http://x/item/1"}]}, {}
    if "/9200338/SK_A_1.json" in url:
        return 200, {"object": {"title": "Self-portrait", "type": "IMAGE",
                                "dataProvider": "Rijksmuseum",
                                "year": "1887",
                                "guid": "http://x/item/1"}}, {}
    if "/9200338/MISSING.json" in url:
        return 404, None, {}
    return 404, None, {}


class TestEuropeana(_ArchiveTestCase):
    routes = {"https://api.europeana.eu": _europeana_dispatch}

    def test_search_ok(self):
        out = archive.europeana_search("van gogh", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        item = out["items"][0]
        self.assertEqual(item["title"], "Self-portrait")
        self.assertEqual(item["creators"], ["Van Gogh"])
        self.assertEqual(item["data_provider"], "Rijksmuseum")
        self.assertEqual(item["id"], "/9200338/SK_A_1")

    def test_search_media_type(self):
        out = archive.europeana_search("van gogh", media_type="image")
        self.assertTrue(out["ok"])
        self.assertEqual(out["media_type"], "IMAGE")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.europeana_search("")
        with self.assertRaises(ValidationError):
            archive.europeana_search("x", media_type="PDF")

    def test_search_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = archive.europeana_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("EUROPEANA_API_KEY", out["error"])

    def test_record_ok(self):
        out = archive.europeana_record("/9200338/SK_A_1")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Self-portrait")
        self.assertEqual(out["data_provider"], "Rijksmuseum")

    def test_record_nao_encontrado(self):
        out = archive.europeana_record("9200338/MISSING")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_record_id_invalido(self):
        for bad in ("", "sem-barra", "abc/def"):
            with self.assertRaises(ValidationError, msg=bad):
                archive.europeana_record(bad)


class TestEuropeanaErrors(_ArchiveTestCase):
    routes = {"https://api.europeana.eu":
              lambda url: (200, {"success": False, "error": "bad query"}, {})}

    def test_success_false(self):
        out = archive.europeana_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("bad query", out["error"])


# --- Trove ------------------------------------------------------------------

def _trove_dispatch(url: str):
    if "key=test-trove-key" not in url:
        return 401, {"error": "invalid key"}, {}
    if "category=newspaper" in url:
        return 200, {"category": [{"name": "newspaper", "records": {
            "total": 1, "work": [
                {"id": "123", "title": "The Sydney Morning Herald",
                 "contributor": ["Fairfax"], "issued": "1900",
                 "type": "newspaper", "troveUrl": "http://trove/x/123"},
            ]}}]}, {}
    return 200, {"category": [
        {"name": "newspaper", "records": {"total": 1, "work": [
            {"id": "1", "title": "Paper", "contributor": ["Ed"],
             "issued": "1900", "type": "newspaper",
             "troveUrl": "http://trove/x/1"}]}},
        {"name": "book", "records": {"total": 2, "work": [
            {"id": "2", "title": "Book A", "contributor": ["Au"],
             "issued": "1850", "type": "book", "troveUrl": "http://trove/x/2"},
            {"id": "3", "title": "Book B", "contributor": ["Au"],
             "issued": "1851", "type": "book", "troveUrl": "http://trove/x/3"}]}},
    ]}, {}


class TestTrove(_ArchiveTestCase):
    routes = {"https://api.trove.nla.gov.au": _trove_dispatch}

    def test_search_categoria(self):
        out = archive.trove_search("sydney", category="newspaper", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(len(out["works"]), 1)
        self.assertEqual(out["works"][0]["title"], "The Sydney Morning Herald")
        self.assertEqual(out["works"][0]["category"], "newspaper")

    def test_search_all_soma_totais(self):
        out = archive.trove_search("sydney", limit=10)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 3)
        self.assertEqual(len(out["works"]), 3)
        self.assertEqual(out["works"][1]["category"], "book")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.trove_search("")
        with self.assertRaises(ValidationError):
            archive.trove_search("x", category="revista")
        with self.assertRaises(ValidationError):
            archive.trove_search("x", limit=0)

    def test_search_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = archive.trove_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("TROVE_API_KEY", out["error"])


# --- DPLA -------------------------------------------------------------------

def _dpla_dispatch(url: str):
    if "api_key=test-dpla-key" not in url:
        return 403, {"message": "Invalid API key"}, {}
    if "/items/" in url and "?" in url:
        item_id = url.split("/items/")[1].split("?")[0]
        if item_id == "missing":
            return 404, None, {}
        return 200, {"count": 1, "docs": [{
            "id": item_id,
            "sourceResource": {"title": "Test Item", "creator": ["Creator"],
                               "description": "Desc", "date": "1900",
                               "type": ["image"], "publisher": "Pub",
                               "subject": ["history"], "rights": "PD"},
            "provider": {"name": "Test Hub"},
            "dataProvider": "Test Library",
            "isShownAt": "http://x/item",
            "object": "http://x/object.jpg",
        }]}, {}
    if "/items" in url:
        return 200, {"count": 2, "docs": [
            {"id": "a1", "sourceResource": {"title": "Item A",
                                           "creator": ["Creator A"]},
             "provider": {"name": "Hub A"}, "isShownAt": "http://x/a"},
            {"id": "b2", "sourceResource": {"title": "Item B"},
             "provider": {"name": "Hub B"}, "isShownAt": "http://x/b"},
        ]}, {}
    return 404, None, {}


class TestDpla(_ArchiveTestCase):
    routes = {"https://api.dp.la": _dpla_dispatch}

    def test_search_ok(self):
        out = archive.dpla_search("ducks", limit=2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["items"][0]["title"], "Item A")
        self.assertEqual(out["items"][0]["provider"], "Hub A")
        self.assertEqual(out["items"][0]["is_shown_at"], "http://x/a")
        self.assertEqual(out["items"][1]["id"], "b2")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.dpla_search("")
        with self.assertRaises(ValidationError):
            archive.dpla_search("x", limit=101)

    def test_search_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = archive.dpla_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("DPLA_API_KEY", out["error"])

    def test_item_ok(self):
        out = archive.dpla_item("abc123")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Test Item")
        self.assertEqual(out["creator"], ["Creator"])
        self.assertEqual(out["object_url"], "http://x/object.jpg")
        self.assertEqual(out["data_provider"], "Test Library")

    def test_item_nao_encontrado(self):
        out = archive.dpla_item("missing")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_item_chave_invalida_403(self):
        with mock.patch.dict(os.environ, {"DPLA_API_KEY": "errada"}):
            out = archive.dpla_search("x")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)


# --- Library of Congress ----------------------------------------------------

def _loc_dispatch(url: str):
    if "/search/" in url:
        return 200, {"results": [
            {"id": "sn83045462", "title": "The Sun", "date": "1910",
             "url": "https://www.loc.gov/item/sn83045462/",
             "item": {"url": "https://www.loc.gov/resource/sn83045462/"},
             "access_restricted": False, "subjects": ["Newspapers"],
             "language": ["eng"], "original_format": ["newspaper"]},
        ], "pagination": {"total": 1, "perpage": 10}}, {}
    if "/item/sn83045462/" in url:
        return 200, {"item": {"title": "The Sun", "date": "1910",
                              "url": "https://www.loc.gov/item/sn83045462/",
                              "description": "Newspaper",
                              "subjects": ["Newspapers"], "language": ["eng"],
                              "original_format": ["newspaper"],
                              "created_published": "New York, 1910"}}, {}
    if "/item/missing/" in url:
        return 404, None, {}
    return 404, None, {}


class TestLoc(_ArchiveTestCase):
    routes = {"https://www.loc.gov": _loc_dispatch}

    def test_search_ok(self):
        out = archive.loc_search("abraham lincoln", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        result = out["results"][0]
        self.assertEqual(result["title"], "The Sun")
        self.assertEqual(result["id"], "sn83045462")
        self.assertEqual(result["subjects"], ["Newspapers"])

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.loc_search("")
        with self.assertRaises(ValidationError):
            archive.loc_search("x", limit=0)

    def test_item_ok(self):
        out = archive.loc_item("sn83045462")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "The Sun")
        self.assertEqual(out["created_published"], "New York, 1910")

    def test_item_com_prefixo(self):
        out = archive.loc_item("item/sn83045462")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])

    def test_item_nao_encontrado(self):
        out = archive.loc_item("missing")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])


class TestLocErrors(_ArchiveTestCase):
    routes = {"https://www.loc.gov": lambda url: (403, {"error": "blocked"}, {})}

    def test_403_tratado_como_erro_remoto(self):
        out = archive.loc_search("x")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)
        self.assertFalse(out["rate_limited"])


# --- Chronicling America ----------------------------------------------------

class TestChronicling(_ArchiveTestCase):
    routes = {"https://www.loc.gov": lambda url: (200, {
        "results": [
            {"id": "sn87090072", "title": "The Lincoln County leader",
             "date": "1883-06-16",
             "url": "https://www.loc.gov/resource/sn87090072/1883-06-16/ed-1/?sp=2",
             "item": {"url": "https://www.loc.gov/item/sn87090072/"},
             "access_restricted": False},
        ], "pagination": {"total": 5, "perpage": 10}}, {})}

    def test_search_ok(self):
        out = archive.chronicling_search("lincoln", limit=2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "chronicling")
        self.assertEqual(out["total"], 5)
        self.assertEqual(out["results"][0]["date"], "1883-06-16")
        called_url = self.stub.calls[0][0]
        self.assertIn("collections/chronicling-america", called_url)
        self.assertIn("fo=json", called_url)

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.chronicling_search("")
        with self.assertRaises(ValidationError):
            archive.chronicling_search("x", limit=101)

# --- NARA -------------------------------------------------------------------

def _nara_dispatch(url: str, **kwargs):
    headers = kwargs.get("headers", {})
    if headers.get("x-api-key") != "test-nara-key":
        return 401, {"message": "Unauthorized"}, {}
    if "/records/search" in url:
        return 200, {"body": {"hits": {"total": {"value": 1}, "hits": [
            {"_source": {"naId": "596191", "title": "Constitution",
                         "description": "US Constitution",
                         "level": "item",
                         "typeOfMaterials": ["Textual Records"],
                         "recordGroupNumber": "11",
                         "startDate": "1787", "endDate": "1787",
                         "availableOnline": True,
                         "creators": ["Constitutional Convention"]}},
        ]}}}, {}
    if "/records/596191" in url:
        return 200, {"body": {"hits": {"total": {"value": 1}, "hits": [
            {"_source": {"naId": "596191", "title": "Constitution",
                         "level": "item", "typeOfMaterials": ["Textual Records"],
                         "availableOnline": True}},
        ]}}}, {}
    if "/records/999999" in url:
        return 404, None, {}
    return 404, None, {}


class TestNara(_ArchiveTestCase):
    routes = {"https://catalog.archives.gov": _nara_dispatch}

    def test_search_ok(self):
        out = archive.nara_search("constitution", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        record = out["records"][0]
        self.assertEqual(record["na_id"], "596191")
        self.assertEqual(record["title"], "Constitution")
        self.assertEqual(record["type_of_materials"], ["Textual Records"])
        self.assertTrue(record["available_online"])

    def test_search_available_online_param(self):
        out = archive.nara_search("constitution", available_online=True)
        self.assertTrue(out["ok"])
        called_url = self.stub.calls[0][0]
        self.assertIn("availableOnline=true", called_url)
        called_headers = self.stub.calls[0][1].get("headers", {})
        self.assertEqual(called_headers.get("x-api-key"), "test-nara-key")

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.nara_search("")
        with self.assertRaises(ValidationError):
            archive.nara_search("x", limit=0)

    def test_search_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = archive.nara_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("NARA_API_KEY", out["error"])

    def test_record_ok(self):
        out = archive.nara_record("596191")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Constitution")
        self.assertEqual(out["url"], "https://catalog.archives.gov/id/596191")

    def test_record_nao_encontrado(self):
        out = archive.nara_record("999999")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_record_na_id_invalido(self):
        for bad in ("", "abc", "12a", "-5"):
            with self.assertRaises(ValidationError, msg=bad):
                archive.nara_record(bad)


# --- Gallica ----------------------------------------------------------------

class TestGallica(_ArchiveTestCase):
    routes = {"https://gallica.bnf.fr": (200, GALLICA_XML.encode("utf-8"), {})}

    def test_search_ok(self):
        out = archive.gallica_search("les misérables", limit=2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(len(out["documents"]), 2)
        doc = out["documents"][0]
        self.assertEqual(doc["title"], "Les Misérables")
        self.assertEqual(doc["creator"], "Victor Hugo")
        self.assertEqual(doc["date"], "1862")
        self.assertEqual(doc["identifier"], "ark:/12148/bpt6k123456")
        self.assertEqual(doc["url"], "https://gallica.bnf.fr/ark:/12148/bpt6k123456")

    def test_search_campo_title(self):
        out = archive.gallica_search("misérables", field="title")
        self.assertTrue(out["ok"])
        called_url = self.stub.calls[0][0]
        self.assertIn("dc.title", called_url)
        self.assertIn("recordSchema=dublincore", called_url)

    def test_search_validacao(self):
        with self.assertRaises(ValidationError):
            archive.gallica_search("")
        with self.assertRaises(ValidationError):
            archive.gallica_search("x", field="subject")
        with self.assertRaises(ValidationError):
            archive.gallica_search("x", limit=0)


class TestGallicaErrors(_ArchiveTestCase):
    routes = {"https://gallica.bnf.fr": (200, b"<srw:quebrado", {})}

    def test_xml_invalido(self):
        out = archive.gallica_search("x")
        self.assertFalse(out["ok"])
        self.assertIn("XML inválido", out["error"])


# --- HathiTrust -------------------------------------------------------------

def _hathitrust_dispatch(url: str):
    if "/brief/isbn/9780140444308.json" in url:
        return 200, {"records": {"001": {
            "recordURL": "https://catalog.hathitrust.org/Record/001",
            "titles": ["Les Misérables"],
            "isbns": ["9780140444308"], "oclcs": ["12345"],
            "publishDates": ["1862"]}},
            "items": [{"htid": "mdp.39015000000001", "orig": "UMICH",
                       "rightsCode": "pd", "lastUpdate": "20200101"}]}, {}
    if "/brief/oclc/999999.json" in url:
        return 200, {"records": {}, "items": []}, {}
    if "/brief/lccn/abc.json" in url:
        return 404, None, {}
    return 404, None, {}


class TestHathiTrust(_ArchiveTestCase):
    routes = {"https://catalog.hathitrust.org": _hathitrust_dispatch}

    def test_volume_isbn_ok(self):
        out = archive.hathitrust_volume("978-0-14-044430-8")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Les Misérables")
        self.assertEqual(out["isbns"], ["9780140444308"])
        self.assertEqual(out["oclcs"], ["12345"])
        self.assertEqual(out["publish_dates"], ["1862"])
        self.assertEqual(len(out["items"]), 1)
        self.assertEqual(out["items"][0]["htid"], "mdp.39015000000001")
        self.assertEqual(out["items"][0]["rights_code"], "pd")

    def test_volume_oclc_sem_registro(self):
        out = archive.hathitrust_volume("999999", id_type="oclc")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_volume_lccn_404(self):
        out = archive.hathitrust_volume("abc", id_type="lccn")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_volume_validacao(self):
        with self.assertRaises(ValidationError):
            archive.hathitrust_volume("")
        with self.assertRaises(ValidationError):
            archive.hathitrust_volume("123", id_type="doi")


# --- Harvard LibraryCloud ---------------------------------------------------

def _harvard_dispatch(url: str):
    if "title=Hamlet" in url:
        return 200, {"pagination": {"numFound": 1, "start": 0, "limit": 10},
                     "items": {"dc": [
                         {"title": ["Hamlet"], "creator": ["Shakespeare, William"],
                          "date": ["1603"], "publisher": ["N. Ling"],
                          "type": ["Text"], "language": ["eng"],
                          "identifier": ["9780000000000"],
                          "subject": ["Drama"]},
                     ]}}, {}
    if "q=peanuts" in url:
        return 200, {"pagination": {"numFound": 2, "start": 0, "limit": 10},
                     "items": {"dc": [
                         {"title": ["Peanuts"], "creator": ["Schulz, Charles M."],
                          "date": ["1950"], "type": ["Text"]},
                         {"title": ["Donuts"], "creator": ["Edge, John T."],
                          "date": ["2006"], "type": ["Text"]},
                     ]}}, {}
    return 200, {"pagination": {"numFound": 0}, "items": {"dc": []}}, {}


class TestHarvard(_ArchiveTestCase):
    routes = {"https://api.lib.harvard.edu": _harvard_dispatch}

    def test_search_keyword_ok(self):
        out = archive.harvard_search("peanuts", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["records"][0]["title"], "Peanuts")
        self.assertEqual(out["records"][0]["creators"], ["Schulz, Charles M."])
        self.assertEqual(out["records"][1]["title"], "Donuts")

    def test_search_por_titulo(self):
        out = archive.harvard_search(title="Hamlet")
        self.assertTrue(out["ok"])
        self.assertEqual(out["records"][0]["title"], "Hamlet")
        self.assertEqual(out["records"][0]["date"], "1603")
        self.assertEqual(out["records"][0]["subjects"], ["Drama"])
        called_url = self.stub.calls[0][0]
        self.assertIn("items.dc.json", called_url)

    def test_search_por_titulo_e_autor(self):
        out = archive.harvard_search(title="Hamlet", author="Shakespeare")
        self.assertTrue(out["ok"])
        called_url = self.stub.calls[0][0]
        self.assertIn("title=Hamlet", called_url)
        self.assertIn("name=Shakespeare", called_url)

    def test_search_sem_criterio(self):
        with self.assertRaises(ValidationError):
            archive.harvard_search()
        with self.assertRaises(ValidationError):
            archive.harvard_search(query="   ")
        with self.assertRaises(ValidationError):
            archive.harvard_search("x", limit=0)

    def test_search_vazio_ok(self):
        out = archive.harvard_search("zzzzzz")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 0)
        self.assertEqual(out["records"], [])


class TestHarvardErrors(_ArchiveTestCase):
    routes = {"https://api.lib.harvard.edu":
              lambda url: (429, {"error": "too fast"}, {"Retry-After": "300"})}

    def test_rate_limit(self):
        out = archive.harvard_search("x")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], "300")


# --- Registro de fontes -----------------------------------------------------

class TestRegistry(unittest.TestCase):
    def test_sources_cobre_12_fontes(self):
        self.assertEqual(len(archive.SOURCES), 12)
        for key, info in archive.SOURCES.items():
            self.assertTrue(info["name"], key)
            self.assertTrue(info["url"].startswith("https://"), key)
            self.assertIn("needs_key", info)
            self.assertTrue(info["free_tier"], key)
            self.assertTrue(info["functions"], key)
            for func_name in info["functions"]:
                self.assertTrue(callable(getattr(archive, func_name, None)),
                                func_name)
                self.assertIn(func_name, archive.__all__)

    def test_not_linked_vazio(self):
        self.assertEqual(archive.NOT_LINKED, {})

    def test_todas_funcoes_publicas_em_sources(self):
        listed = {name for info in archive.SOURCES.values()
                  for name in info["functions"]}
        self.assertEqual(set(archive.__all__), listed)


if __name__ == "__main__":
    unittest.main()
