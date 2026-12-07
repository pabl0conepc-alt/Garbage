"""Grupo G7 (subdomínios): permutações, DoH, takeover, Wayback, vhost.

Todos os testes usam fixtures sintéticas em memória; o transporte HTTP é
sempre um mock passado como ``fetcher`` — nenhuma rede ao vivo.
"""

import hashlib
import json
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_subdomains as sub
from garbage_intel.net import FetchResult, NetworkError

TYPES = {"A": 1, "AAAA": 28, "CNAME": 5}


def result(url, status, body, headers=None):
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def doh_fetch(records, nxdomain=()):
    """Mock de DoH: records {(nome, tipo): [dados...]}, nxdomain {nomes}."""

    def fetch(url, **options):
        query = parse_qs(urlsplit(url).query)
        name, kind = query["name"][0], query["type"][0]
        answers = [
            {"name": name, "type": TYPES[kind], "data": data}
            for data in records.get((name, kind), [])
        ]
        status = 3 if name in nxdomain else 0
        return result(url, 200, json.dumps({"Status": status, "Answer": answers}).encode())

    return fetch


def cdx_fetch(urls):
    """Mock da CDX: devolve as URLs dadas como lista JSON (com cabeçalho)."""

    def fetch(url, **options):
        assert "web.archive.org" in url
        payload = [["original"]] + [[item] for item in urls]
        return result(url, 200, json.dumps(payload).encode())

    return fetch


class PermutationsTests(unittest.TestCase):
    def test_basic_and_dotted_words(self):
        self.assertEqual(
            sub.subdomain_permutations("Example.COM.", ["www", "api.v2", "WWW", "  mail "]),
            ["www.example.com", "api.v2.example.com", "mail.example.com"],
        )

    def test_invalid_words_ignored_and_empty(self):
        self.assertEqual(sub.subdomain_permutations("example.com", ["bad word", "", "ok_1"]), [])
        self.assertEqual(sub.subdomain_permutations("example.com", []), [])

    def test_invalid_domain_and_words(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_permutations("", ["www"])
        with self.assertRaises(ValidationError):
            sub.subdomain_permutations("not a domain", ["www"])
        with self.assertRaises(ValidationError):
            sub.subdomain_permutations("example.com", "www")
        with self.assertRaises(ValidationError):
            sub.subdomain_permutations("example.com", ["www"] * 1001)


class ResolveBatchTests(unittest.TestCase):
    def test_resolves_a_and_aaaa_and_nxdomain(self):
        records = {
            ("www.example.com", "A"): ["93.184.216.34"],
            ("api.example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        }
        out = sub.subdomain_resolve_batch(
            ["www.example.com", "api.example.com", "gone.example.com"],
            fetcher=doh_fetch(records, nxdomain={"gone.example.com"}),
        )
        self.assertEqual(out["www.example.com"], ["93.184.216.34"])
        self.assertEqual(out["api.example.com"], ["2606:2800:220:1:248:1893:25c8:1946"])
        self.assertIsNone(out["gone.example.com"])

    def test_single_host_failure_does_not_abort_batch(self):
        def fetch(url, **options):
            query = parse_qs(urlsplit(url).query)
            if query["name"][0] == "bad.example.com":
                return result(url, 500, b"boom")
            return doh_fetch({("www.example.com", "A"): ["93.184.216.34"]})(url, **options)

        out = sub.subdomain_resolve_batch(["www.example.com", "bad.example.com"], fetcher=fetch)
        self.assertEqual(out["www.example.com"], ["93.184.216.34"])
        self.assertIsNone(out["bad.example.com"])

    def test_empty_and_too_many(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_resolve_batch([], fetcher=doh_fetch({}))
        with self.assertRaises(ValidationError):
            sub.subdomain_resolve_batch(["h.example.com"] * 501, fetcher=doh_fetch({}))


class TakeoverSignaturesTests(unittest.TestCase):
    def test_known_services(self):
        self.assertEqual(
            sub.subdomain_takeover_signatures("old-site.herokuapp.com."),
            [{"service": "Heroku", "suffix": "herokuapp.com", "confidence": "high"}],
        )
        self.assertEqual(
            sub.subdomain_takeover_signatures("bucket.s3.amazonaws.com"),
            [{"service": "Amazon S3", "suffix": "s3.amazonaws.com", "confidence": "high"}],
        )
        self.assertEqual(
            sub.subdomain_takeover_signatures("pages.github.io"),
            [{"service": "GitHub Pages", "suffix": "github.io", "confidence": "high"}],
        )

    def test_unknown_and_invalid(self):
        self.assertEqual(sub.subdomain_takeover_signatures("cdn.example.net"), [])
        self.assertEqual(sub.subdomain_takeover_signatures("ns1.example.com"), [])
        with self.assertRaises(ValidationError):
            sub.subdomain_takeover_signatures("")


class TakeoverCheckTests(unittest.TestCase):
    def test_dangling_heroku_is_vulnerable(self):
        records = {("old.example.com", "CNAME"): ["old-site.herokuapp.com."]}
        out = sub.subdomain_takeover_check(
            "old.example.com", fetcher=doh_fetch(records, nxdomain={"old-site.herokuapp.com"})
        )
        self.assertTrue(out["vulnerable"])
        self.assertEqual(out["evidence"]["cname"], "old-site.herokuapp.com")
        self.assertTrue(out["evidence"]["target_nxdomain"])
        self.assertEqual(out["evidence"]["signatures"][0]["service"], "Heroku")

    def test_live_target_is_not_vulnerable(self):
        records = {
            ("old.example.com", "CNAME"): ["old-site.herokuapp.com."],
            ("old-site.herokuapp.com", "A"): ["1.2.3.4"],
        }
        out = sub.subdomain_takeover_check("old.example.com", fetcher=doh_fetch(records))
        self.assertFalse(out["vulnerable"])
        self.assertTrue(out["evidence"]["target_resolves"])

    def test_no_cname_and_unknown_service(self):
        out = sub.subdomain_takeover_check("www.example.com", fetcher=doh_fetch({}))
        self.assertFalse(out["vulnerable"])
        self.assertIsNone(out["evidence"]["cname"])
        records = {("x.example.com", "CNAME"): ["cdn.example.net."]}
        out = sub.subdomain_takeover_check("x.example.com", fetcher=doh_fetch(records))
        self.assertFalse(out["vulnerable"])
        self.assertEqual(out["evidence"]["signatures"], [])

    def test_invalid_domain(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_takeover_check("")


class WaybackTests(unittest.TestCase):
    def test_hosts_from_cdx(self):
        urls = [
            "http://www.example.com/a",
            "https://api.example.com/b",
            "https://api.example.com/b",  # duplicata
            "https://other.com/c",  # fora do domínio
            "http://blog.sub.example.com/d",
        ]
        out = sub.subdomain_from_wayback("example.com", fetcher=cdx_fetch(urls))
        self.assertEqual(out, ["www.example.com", "api.example.com", "blog.sub.example.com"])

    def test_http_error_raises(self):
        def fetch(url, **options):
            return result(url, 500, b"boom")

        with self.assertRaises(NetworkError):
            sub.subdomain_from_wayback("example.com", fetcher=fetch)

    def test_invalid_domain(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_from_wayback("")


class WordlistTests(unittest.TestCase):
    def test_default_wordlist(self):
        words = sub.subdomain_wordlist_default()
        for expected in ("www", "mail", "api", "dev", "staging", "admin", "vpn", "cdn"):
            self.assertIn(expected, words)
        self.assertEqual(len(words), len(set(words)))
        self.assertTrue(all(word == word.lower() and " " not in word for word in words))
        words.append("x")
        self.assertNotIn("x", sub.subdomain_wordlist_default())


class DedupeNormalizeTests(unittest.TestCase):
    def test_normalize_and_dedupe(self):
        self.assertEqual(
            sub.subdomain_dedupe_normalize(
                [
                    "WWW.Example.COM.",
                    "www.example.com",
                    "*.api.example.com",
                    "https://blog.example.com/post",
                    "  mail.example.com  ",
                    "",
                    "bad host",
                    123,
                    "api.example.com",
                ]
            ),
            ["www.example.com", "api.example.com", "blog.example.com", "mail.example.com"],
        )

    def test_invalid_input(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_dedupe_normalize("www.example.com")


class VhostCheckTests(unittest.TestCase):
    def test_status_title_and_server(self):
        body = b"<html><head><title>  Painel \n Admin </title></head></html>"

        def fetch(url, **options):
            assert url == "https://www.example.com/"
            assert options["allowed_hosts"] == ("www.example.com",)
            return result(url, 200, body, headers={"Server": "nginx/1.24"})

        out = sub.subdomain_vhost_check("www.example.com", fetcher=fetch)
        self.assertEqual(out, {
            "host": "www.example.com",
            "status": 200,
            "title": "Painel Admin",
            "server": "nginx/1.24",
            "final_url": "https://www.example.com/",
        })

    def test_404_without_title_or_server(self):
        def fetch(url, **options):
            return result(url, 404, b"<html></html>")

        out = sub.subdomain_vhost_check("gone.example.com", fetcher=fetch)
        self.assertEqual(out["status"], 404)
        self.assertEqual(out["title"], "")
        self.assertEqual(out["server"], "")

    def test_invalid_host(self):
        with self.assertRaises(ValidationError):
            sub.subdomain_vhost_check("")


class ModuleFetchTests(unittest.TestCase):
    def test_module_fetch_is_patchable(self):
        """O FETCH do módulo pode ser trocado (padrão do projeto)."""
        with mock.patch.object(sub, "FETCH", doh_fetch({("www.example.com", "A"): ["93.184.216.34"]})):
            out = sub.subdomain_resolve_batch(["www.example.com"])
        self.assertEqual(out["www.example.com"], ["93.184.216.34"])


if __name__ == "__main__":
    unittest.main()
