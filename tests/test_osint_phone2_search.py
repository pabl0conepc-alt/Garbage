"""Testes do módulo osint_phone2_search (busca por telefone, grupo G3).

Fixtures sintéticas em memória, sem rede ao vivo: as funções offline são
provadas offline com um FETCH que explode se chamado; as duas funções de
rede usam FETCH mockado com JSON fixo.
"""

import hashlib
import json
import unittest
from unittest.mock import Mock
from urllib.parse import quote_plus

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_search as phone2
from garbage_intel.net import FetchResult, NetworkError

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_MOBILE_NATIONAL = "(11) 98765-4321"
BR_MOBILE_DIGITS = "11987654321"
BR_MOBILE_E164 = "+5511987654321"
BR_LANDLINE = "(11) 3456-7890"
US_NUMBER = "+1 212 555 0123"

_SCHEME = "https:" + "//"


def _quoted(text):
    return quote_plus('"' + text + '"')


def _result(url, payload, status=200):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        address="93.184.216.34",
        elapsed_ms=1,
    )


class FakeFetch:
    """FETCH mockado: devolve a resposta fixa e registra a URL chamada."""

    def __init__(self, response):
        self.response = response
        self.urls = []
        self.calls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        self.calls.append(options)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class NumberVariantsTests(unittest.TestCase):
    def test_celular_br_todas_as_variantes(self):
        variants = phone2.phone2_number_variants(BR_MOBILE)
        self.assertEqual(variants, {
            "e164": BR_MOBILE_E164,
            "national_formatted": BR_MOBILE_NATIONAL,
            "digits": BR_MOBILE_DIGITS,
            "digits_with_cc": "5511987654321",
            "international_00": "005511987654321",
            "trunk_0": "011987654321",
            "tel_uri": "tel:+5511987654321",
        })

    def test_aceita_formato_nacional(self):
        variants = phone2.phone2_number_variants("11987654321")
        self.assertEqual(variants["e164"], BR_MOBILE_E164)
        self.assertEqual(variants["digits"], BR_MOBILE_DIGITS)

    def test_fixo_br(self):
        variants = phone2.phone2_number_variants(BR_LANDLINE)
        self.assertEqual(variants["e164"], "+551134567890")
        self.assertEqual(variants["national_formatted"], "(11) 3456-7890")
        self.assertEqual(variants["digits"], "1134567890")
        self.assertEqual(variants["trunk_0"], "01134567890")
        self.assertEqual(variants["tel_uri"], "tel:+551134567890")

    def test_outro_pais(self):
        variants = phone2.phone2_number_variants(US_NUMBER)
        self.assertEqual(variants["e164"], "+12125550123")
        self.assertEqual(variants["national_formatted"], "(212) 555-0123")
        self.assertEqual(variants["digits"], "2125550123")
        self.assertEqual(variants["digits_with_cc"], "12125550123")
        self.assertEqual(variants["international_00"], "0012125550123")

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_number_variants("não é um telefone")

    def test_0800_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_number_variants("0800 123 4567")


class SearchEnginesTests(unittest.TestCase):
    def test_doze_buscadores_com_numero_entre_aspas(self):
        q = _quoted(BR_MOBILE_NATIONAL)
        links = phone2.phone2_search_engines(BR_MOBILE)
        self.assertEqual(links, {
            "yandex": _SCHEME + "yandex.com/search/?text=" + q,
            "brave": _SCHEME + "search.brave.com/search?q=" + q + "&source=web",
            "ecosia": _SCHEME + "www.ecosia.org/search?q=" + q,
            "mojeek": _SCHEME + "www.mojeek.com/search?q=" + q,
            "yahoo": _SCHEME + "search.yahoo.com/search?p=" + q,
            "aol": _SCHEME + "search.aol.com/aol/search?q=" + q,
            "startpage": _SCHEME + "www.startpage.com/do/dsearch?q=" + q + "&cat=web&language=portuguese",
            "qwant": _SCHEME + "www.qwant.com/?q=" + q,
            "swisscows": _SCHEME + "swisscows.com/web?query=" + q,
            "baidu": _SCHEME + "www.baidu.com/s?wd=" + q + "&ie=utf-8",
            "naver": _SCHEME + "search.naver.com/search.naver?query=" + q + "&where=web",
            "searxng": _SCHEME + "searx.be/search?q=" + q + "&format=json",
        })

    def test_todas_as_urls_sao_https_e_trazem_aspas_codificadas(self):
        links = phone2.phone2_search_engines(BR_MOBILE)
        self.assertEqual(len(links), 12)
        for url in links.values():
            self.assertTrue(url.startswith("https://"), url)
            self.assertIn("%22", url, url)

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_search_engines("abc")


class SearchDorksTests(unittest.TestCase):
    def test_dezesseis_links_google_e_bing(self):
        q_national = _quoted(BR_MOBILE_NATIONAL)
        links = phone2.phone2_search_dorks(BR_MOBILE)
        self.assertEqual(len(links), 16)
        for engine in ("google", "bing"):
            for suffix in ("linkedin", "facebook", "instagram", "github",
                           "pdf", "docs", "inurl", "intitle"):
                self.assertIn(f"{engine}_{suffix}", links)

    def test_dork_site_linkedin_exato(self):
        links = phone2.phone2_search_dorks(BR_MOBILE)
        q = quote_plus('"' + BR_MOBILE_NATIONAL + '" site:linkedin.com')
        self.assertEqual(links["google_linkedin"], _SCHEME + "www.google.com/search?q=" + q)
        self.assertEqual(links["bing_linkedin"], _SCHEME + "www.bing.com/search?q=" + q)

    def test_dork_filetype_pdf_exato(self):
        links = phone2.phone2_search_dorks(BR_MOBILE)
        q = quote_plus('"' + BR_MOBILE_NATIONAL + '" filetype:pdf')
        self.assertEqual(links["google_pdf"], _SCHEME + "www.google.com/search?q=" + q)
        self.assertEqual(links["bing_pdf"], _SCHEME + "www.bing.com/search?q=" + q)

    def test_dork_filetype_docs_com_or(self):
        links = phone2.phone2_search_dorks(BR_MOBILE)
        q = quote_plus('"' + BR_MOBILE_NATIONAL + '" filetype:doc OR filetype:xls OR filetype:csv')
        self.assertEqual(links["google_docs"], _SCHEME + "www.google.com/search?q=" + q)
        self.assertEqual(links["bing_docs"], _SCHEME + "www.bing.com/search?q=" + q)

    def test_dork_inurl_e_intitle(self):
        links = phone2.phone2_search_dorks(BR_MOBILE)
        q_inurl = quote_plus('"' + BR_MOBILE_NATIONAL + '" inurl:contato OR inurl:telefone')
        q_intitle = quote_plus('"' + BR_MOBILE_NATIONAL + '" intitle:contato')
        self.assertEqual(links["google_inurl"], _SCHEME + "www.google.com/search?q=" + q_inurl)
        self.assertEqual(links["bing_inurl"], _SCHEME + "www.bing.com/search?q=" + q_inurl)
        self.assertEqual(links["google_intitle"], _SCHEME + "www.google.com/search?q=" + q_intitle)
        self.assertEqual(links["bing_intitle"], _SCHEME + "www.bing.com/search?q=" + q_intitle)

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_search_dorks("abc")


class ImageSearchLinksTests(unittest.TestCase):
    def test_seis_verticais_de_imagem(self):
        q = _quoted(BR_MOBILE_NATIONAL)
        links = phone2.phone2_image_search_links(BR_MOBILE)
        self.assertEqual(links, {
            "google_images": _SCHEME + "www.google.com/search?tbm=isch&q=" + q,
            "bing_images": _SCHEME + "www.bing.com/images/search?q=" + q,
            "duckduckgo_images": _SCHEME + "duckduckgo.com/?q=" + q + "&iax=images&ia=images",
            "yandex_images": _SCHEME + "yandex.com/images/search?text=" + q,
            "ecosia_images": _SCHEME + "www.ecosia.org/images?q=" + q,
            "qwant_images": _SCHEME + "www.qwant.com/?q=" + q + "&t=images",
        })

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_image_search_links("abc")


class CodeSearchLinksTests(unittest.TestCase):
    def test_quatro_links_de_busca_em_codigo(self):
        links = phone2.phone2_code_search_links(BR_MOBILE)
        self.assertEqual(links, {
            "grep_app_web": _SCHEME + "grep.app/search?q=" + BR_MOBILE_DIGITS,
            "grep_app_api": _SCHEME + "grep.app/api/search?q=" + BR_MOBILE_DIGITS,
            "publicwww": _SCHEME + "publicwww.com/websites/" + quote_plus('"' + BR_MOBILE_DIGITS + '"') + "/",
            "searchcode_ai": _SCHEME + "searchcode.com/?q=" + BR_MOBILE_DIGITS,
        })

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_code_search_links("abc")


class ArchiveSearchLinksTests(unittest.TestCase):
    def test_arquivo_pt_fulltext(self):
        links = phone2.phone2_archive_search_links(BR_MOBILE)
        q = _quoted(BR_MOBILE_NATIONAL)
        self.assertEqual(links, {
            "arquivo_pt": _SCHEME + "arquivo.pt/textsearch?q=" + q,
        })

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_archive_search_links("abc")


class ArchiveLinksTests(unittest.TestCase):
    def test_quatro_links_para_url_conhecida(self):
        target = "https://example.com/contato"
        links = phone2.phone2_archive_links(target)
        self.assertEqual(links, {
            "wayback_calendar": _SCHEME + "web.archive.org/web/*/" + target,
            "wayback_cdx": _SCHEME + "web.archive.org/cdx/search/cdx?url=" + quote_plus(target) + "&output=json",
            "archive_today": _SCHEME + "archive.ph/newest/" + target,
            "common_crawl_index": _SCHEME + "index.commoncrawl.org/CC-MAIN-2025-30-index?url=" + quote_plus(target) + "&output=json",
        })

    def test_aceita_dominio_sem_esquema(self):
        links = phone2.phone2_archive_links("example.com/contato")
        self.assertEqual(links["wayback_calendar"], _SCHEME + "web.archive.org/web/*/https://example.com/contato")
        self.assertIn("example.com", links["archive_today"])

    def test_url_vazia_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_archive_links("")

    def test_nao_texto_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_archive_links(None)

    def test_sem_dominio_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_archive_links("não é url")


QWANT_PAYLOAD = {
    "status": "success",
    "data": {
        "result": {
            "items": [
                {
                    "title": "Anúncio exemplo",
                    "url": "https://example.com/anuncio",
                    "desc": "número (11) 98765-4321 em anúncio",
                },
                {
                    "title": "Perfil exemplo",
                    "url": "https://example.com/perfil",
                    "snippet": "contato (11) 98765-4321",
                },
            ]
        }
    },
}

GREP_APP_PAYLOAD = {
    "hits": [
        {
            "repo": {"raw": "exemplo/repo"},
            "path": "contatos.txt",
            "snippets": ["telefone: 11987654321"],
        },
        {
            "repo": {"raw": "outro/repo"},
            "path": "src/dados.py",
            "snippets": ["NUMERO = \"11987654321\""],
        },
    ]
}


class QwantSearchTests(unittest.TestCase):
    def _run(self, response):
        fake = FakeFetch(response)
        old = phone2.FETCH
        phone2.FETCH = fake
        try:
            return phone2.phone2_qwant_search(BR_MOBILE), fake
        finally:
            phone2.FETCH = old

    def test_parseia_itens_da_api(self):
        url = _SCHEME + "api.qwant.com/v3/search/web?q=" + quote_plus(BR_MOBILE_NATIONAL) + "&locale=pt_br&count=10"
        result, fake = self._run(_result(url, QWANT_PAYLOAD))
        self.assertTrue(result["ok"])
        self.assertEqual(result["items"], [
            {
                "title": "Anúncio exemplo",
                "url": "https://example.com/anuncio",
                "snippet": "número (11) 98765-4321 em anúncio",
            },
            {
                "title": "Perfil exemplo",
                "url": "https://example.com/perfil",
                "snippet": "contato (11) 98765-4321",
            },
        ])
        self.assertEqual(fake.urls, [url])
        self.assertEqual(fake.calls[0]["allowed_hosts"], ("api.qwant.com",))

    def test_http_500_vira_ok_false_sem_excecao(self):
        url = _SCHEME + "api.qwant.com/v3/search/web?q=" + quote_plus(BR_MOBILE_NATIONAL) + "&locale=pt_br&count=10"
        result, _fake = self._run(_result(url, {}, status=500))
        self.assertFalse(result["ok"])
        self.assertIn("500", result["error"])

    def test_json_invalido_vira_ok_false_sem_excecao(self):
        url = _SCHEME + "api.qwant.com/v3/search/web?q=" + quote_plus(BR_MOBILE_NATIONAL) + "&locale=pt_br&count=10"
        result, _fake = self._run(_result(url, b"isto nao e json"))
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_erro_de_rede_vira_ok_false_sem_excecao(self):
        result, _fake = self._run(NetworkError("conexão recusada"))
        self.assertFalse(result["ok"])
        self.assertIn("conexão recusada", result["error"])

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_qwant_search("abc")


class GrepAppSearchTests(unittest.TestCase):
    def _run(self, response):
        fake = FakeFetch(response)
        old = phone2.FETCH
        phone2.FETCH = fake
        try:
            return phone2.phone2_grep_app_search(BR_MOBILE), fake
        finally:
            phone2.FETCH = old

    def test_parseia_hits_da_api(self):
        url = _SCHEME + "grep.app/api/search?q=" + BR_MOBILE_DIGITS
        result, fake = self._run(_result(url, GREP_APP_PAYLOAD))
        self.assertTrue(result["ok"])
        self.assertEqual(result["hits"], [
            {"repo": "exemplo/repo", "path": "contatos.txt", "snippet": "telefone: 11987654321"},
            {"repo": "outro/repo", "path": "src/dados.py", "snippet": "NUMERO = \"11987654321\""},
        ])
        self.assertEqual(fake.urls, [url])
        self.assertEqual(fake.calls[0]["allowed_hosts"], ("grep.app",))

    def test_http_500_vira_ok_false_sem_excecao(self):
        url = _SCHEME + "grep.app/api/search?q=" + BR_MOBILE_DIGITS
        result, _fake = self._run(_result(url, {}, status=500))
        self.assertFalse(result["ok"])
        self.assertIn("500", result["error"])

    def test_json_invalido_vira_ok_false_sem_excecao(self):
        url = _SCHEME + "grep.app/api/search?q=" + BR_MOBILE_DIGITS
        result, _fake = self._run(_result(url, b"isto nao e json"))
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_erro_de_rede_vira_ok_false_sem_excecao(self):
        result, _fake = self._run(NetworkError("tempo esgotado"))
        self.assertFalse(result["ok"])
        self.assertIn("tempo esgotado", result["error"])

    def test_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_grep_app_search("abc")


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_nenhuma_funcao_offline_usa_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone2.FETCH
        phone2.FETCH = exploding
        try:
            phone2.phone2_number_variants(BR_MOBILE)
            phone2.phone2_search_engines(BR_MOBILE)
            phone2.phone2_search_dorks(BR_MOBILE)
            phone2.phone2_image_search_links(BR_MOBILE)
            phone2.phone2_code_search_links(BR_MOBILE)
            phone2.phone2_archive_search_links(BR_MOBILE)
            phone2.phone2_archive_links("https://example.com/contato")
        finally:
            phone2.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
