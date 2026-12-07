"""Testes offline do grupo G2 (e-mail) da expansão OSINT.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede: o
``FETCH`` do módulo é substituído por um fake que devolve respostas
gravadas nos formatos do DoH da Cloudflare, do RDAP e do HIBP.
"""

import hashlib
import json
import unittest
from datetime import date, datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_email as mail
from garbage_intel.net import FetchResult, NetworkError


def result(url, payload, status=200):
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


class FakeWeb:
    """Devolve respostas gravadas por prefixo de URL e registra as chamadas."""

    def __init__(self, routes):
        self.routes = routes
        self.urls = []
        self.calls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        self.calls.append(options)
        for prefix, response in self.routes:
            if url.startswith(prefix):
                return response if isinstance(response, FetchResult) else result(url, response)
        return result(url, {}, status=404)


def doh_mx(name, answers):
    return {
        "Status": 0,
        "Question": [{"name": name, "type": 15}],
        "Answer": [
            {"name": name, "type": 15, "TTL": 300, "data": data} for data in answers
        ],
    }


RDAP_EXAMPLE = {
    "objectClassName": "domain",
    "handle": "EXAMPLE",
    "ldhName": "example.com",
    "events": [
        {"eventAction": "registration", "eventDate": "2000-01-15T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-06-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-01-15T00:00:00Z"},
    ],
}

HEADERS_EXAMPLE = """Received: from mail.sender.example (192.0.2.10) by mx.receiver.example with ESMTP; Mon, 1 Dec 2026 10:00:30 -0300
Received: from laptop.local (10.0.0.5) by mail.sender.example with ESMTPSA; Mon, 1 Dec 2026 10:00:00 -0300
Received: from internal (172.16.0.2) by laptop.local; Mon, 1 Dec 2026 09:59:30 -0300
From: remetente@example.com
To: destino@example.com
"""


class ParseEmailTests(unittest.TestCase):
    def test_simples(self):
        parsed = mail.parse_email_address("Pablo@Example.COM")
        self.assertEqual(parsed, {"local": "Pablo", "domain": "example.com", "normalized": "pablo@example.com"})

    def test_comentario_e_display_name(self):
        self.assertEqual(
            mail.parse_email_address("Pablo (o analista) <pablo@example.com>")["normalized"],
            "pablo@example.com",
        )
        self.assertEqual(
            mail.parse_email_address("pablo@example.com (comentário)")["normalized"],
            "pablo@example.com",
        )

    def test_quoted_string(self):
        parsed = mail.parse_email_address('"pablo muniz"@example.com')
        self.assertEqual(parsed["local"], '"pablo muniz"')
        self.assertEqual(parsed["domain"], "example.com")

    def test_literal_ip(self):
        parsed = mail.parse_email_address("pablo@[192.0.2.1]")
        self.assertEqual(parsed["domain"], "192.0.2.1")

    def test_invalidos(self):
        for bad in ("", "sem-arroba", "a@@b.com", "pablo@.com", "pa..blo@example.com",
                    ".pablo@example.com", "pablo@example", "pablo@[999.1.1.1]",
                    '"aberto@example.com', "pablo@example.com)"):
            with self.subTest(bad=bad):
                self.assertRaises(ValidationError, mail.parse_email_address, bad)

    def test_nao_string(self):
        self.assertRaises(ValidationError, mail.parse_email_address, None)


class MxRecordsTests(unittest.TestCase):
    def test_ordena_por_preferencia(self):
        web = FakeWeb(
            [(mail.DOH_URL, doh_mx("example.com", ["20 mx2.example.com.", "10 mx1.example.com."]))]
        )
        records = mail.email_mx_records("example.com", fetcher=web)
        self.assertEqual(
            records,
            [
                {"exchange": "mx1.example.com", "preference": 10},
                {"exchange": "mx2.example.com", "preference": 20},
            ],
        )
        self.assertIn("cloudflare-dns.com", web.calls[0]["allowed_hosts"])

    def test_sem_mx(self):
        web = FakeWeb([(mail.DOH_URL, {"Status": 0, "Answer": []})])
        self.assertEqual(mail.email_mx_records("example.com", fetcher=web), [])

    def test_dominio_invalido_e_http_500(self):
        self.assertRaises(ValidationError, mail.email_mx_records, "não-é-domínio")
        web = FakeWeb([(mail.DOH_URL, result("https://x/", {}, status=500))])
        self.assertRaises(NetworkError, mail.email_mx_records, "example.com", fetcher=web)


class DomainAgeTests(unittest.TestCase):
    def test_datas_e_idade(self):
        web = FakeWeb([(mail.RDAP_BOOTSTRAP, RDAP_EXAMPLE)])
        info = mail.email_domain_age("example.com", fetcher=web)
        self.assertEqual(info["created"], "2000-01-15")
        self.assertEqual(info["expires"], "2030-01-15")
        expected = (datetime.now(timezone.utc).date() - date(2000, 1, 15)).days
        self.assertEqual(info["age_days"], expected)

    def test_dominio_inexistente(self):
        web = FakeWeb([])
        info = mail.email_domain_age("naoexiste.invalid", fetcher=web)
        self.assertEqual(info, {"created": None, "age_days": None, "expires": None})

    def test_sem_data_de_registro(self):
        web = FakeWeb([(mail.RDAP_BOOTSTRAP, {"events": []})])
        info = mail.email_domain_age("example.com", fetcher=web)
        self.assertIsNone(info["created"])
        self.assertIsNone(info["age_days"])


class PatternCandidatesTests(unittest.TestCase):
    def test_permutacoes_comuns(self):
        candidates = mail.email_pattern_candidates("Pablo", "Muniz", "Example.COM")
        self.assertEqual(candidates[0], "pablo.muniz@example.com")
        for expected in (
            "pablomuniz@example.com",
            "p.muniz@example.com",
            "pablo.m@example.com",
            "pmuniz@example.com",
            "pablo_muniz@example.com",
            "pablo-muniz@example.com",
            "pablo@example.com",
            "muniz@example.com",
        ):
            self.assertIn(expected, candidates)
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_remove_acentos(self):
        candidates = mail.email_pattern_candidates("João", "Antônio", "exemplo.com.br")
        self.assertIn("joao.antonio@exemplo.com.br", candidates)

    def test_nome_vazio(self):
        self.assertRaises(ValidationError, mail.email_pattern_candidates, "", "Muniz", "example.com")
        self.assertRaises(ValidationError, mail.email_pattern_candidates, "Pablo", "123", "example.com")


class DisposableTests(unittest.TestCase):
    def test_descartavel_e_subdominio(self):
        self.assertEqual(
            mail.email_disposable_check("mailinator.com"),
            {"disposable": True, "matched_list": "curada-embutida"},
        )
        self.assertTrue(mail.email_disposable_check("sub.temp-mail.org")["disposable"])

    def test_nao_descartavel(self):
        self.assertEqual(
            mail.email_disposable_check("gmail.com"),
            {"disposable": False, "matched_list": None},
        )

    def test_dominio_invalido(self):
        self.assertRaises(ValidationError, mail.email_disposable_check, "não é domínio")


class PwnedRangeTests(unittest.TestCase):
    def test_parse_resposta(self):
        body = b"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38AB:2\r\n"
        web = FakeWeb([(mail.HIBP_RANGE_URL, result("https://x/", body))])
        entries = mail.pwned_password_range("5BAA6", fetcher=web)
        self.assertEqual(
            entries,
            [
                {"suffix": "0018A45C4D1DEF81644B54AB7F969B88D65", "count": 3},
                {"suffix": "00D4F6E8FA6EECAD2A3AA415EEC418D38AB", "count": 2},
            ],
        )
        self.assertIn("api.pwnedpasswords.com", web.calls[0]["allowed_hosts"])
        self.assertTrue(web.urls[0].endswith("/5BAA6"))

    def test_prefixo_invalido(self):
        for bad in ("", "1234", "123456", "ZZZZZ", "5baa"):
            with self.subTest(bad=bad):
                self.assertRaises(ValidationError, mail.pwned_password_range, bad)

    def test_prefixo_minusculo_normalizado(self):
        web = FakeWeb([(mail.HIBP_RANGE_URL, result("https://x/", b"") )])
        mail.pwned_password_range("5baa6", fetcher=web)
        self.assertTrue(web.urls[0].endswith("/5BAA6"))

    def test_http_429(self):
        web = FakeWeb([(mail.HIBP_RANGE_URL, result("https://x/", {}, status=429))])
        self.assertRaises(NetworkError, mail.pwned_password_range, "5BAA6", fetcher=web)


class HashIdentifyTests(unittest.TestCase):
    def test_md5_ambiguo(self):
        found = mail.password_hash_identify("5d41402abc4b2a76b9719d911017c592")
        types = [item["type"] for item in found]
        self.assertEqual(types[0], "md5")
        self.assertIn("ntlm", types)
        self.assertEqual(found[0]["confidence"], 0.8)

    def test_bcrypt_e_argon2(self):
        bcrypt = "$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        self.assertEqual(mail.password_hash_identify(bcrypt)[0]["type"], "bcrypt")
        argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        self.assertEqual(mail.password_hash_identify(argon)[0]["type"], "argon2")

    def test_sha256_e_sha1(self):
        self.assertEqual(mail.password_hash_identify("a" * 64)[0]["type"], "sha256")
        self.assertEqual(mail.password_hash_identify("a" * 40)[0]["type"], "sha1")

    def test_desconhecido_e_vazio(self):
        self.assertEqual(mail.password_hash_identify("não-é-hash"), [])
        self.assertRaises(ValidationError, mail.password_hash_identify, "")


class HeaderTimelineTests(unittest.TestCase):
    def test_hops_e_atrasos(self):
        hops = mail.email_header_timeline(HEADERS_EXAMPLE)
        self.assertEqual(len(hops), 3)
        self.assertEqual(hops[0]["hop"], 1)
        self.assertEqual(hops[0]["from"], "mail.sender.example")
        self.assertEqual(hops[0]["by"], "mx.receiver.example")
        self.assertEqual(hops[0]["ip"], "192.0.2.10")
        self.assertEqual(hops[0]["delay_s"], 30)
        self.assertEqual(hops[1]["delay_s"], 30)
        self.assertIsNone(hops[2]["delay_s"])
        self.assertEqual(hops[2]["ip"], "172.16.0.2")

    def test_cabecalho_dobrado(self):
        raw = (
            "Received: from a.example (192.0.2.1)\n"
            "\tby b.example with ESMTP;\n"
            "\tMon, 1 Dec 2026 10:00:00 -0300\n"
        )
        hops = mail.email_header_timeline(raw)
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["by"], "b.example")
        self.assertEqual(hops[0]["ip"], "192.0.2.1")

    def test_sem_received_e_vazio(self):
        self.assertEqual(mail.email_header_timeline("From: a@example.com\n"), [])
        self.assertRaises(ValidationError, mail.email_header_timeline, "")


class UsernameDerivationTests(unittest.TestCase):
    def test_derivacoes(self):
        names = mail.email_username_derivation("Pablo.Muniz@example.com")
        for expected in ("pablo.muniz", "pablomuniz", "pablo", "muniz",
                         "p.muniz", "pablo.m", "pmuniz", "pablom", "muniz.pablo"):
            self.assertIn(expected, names)
        self.assertEqual(len(names), len(set(names)))

    def test_tag_plus_ignorada(self):
        names = mail.email_username_derivation("pablo.muniz+github@example.com")
        self.assertIn("pablo.muniz", names)

    def test_email_invalido(self):
        self.assertRaises(ValidationError, mail.email_username_derivation, "não-é-email")


class GravatarTests(unittest.TestCase):
    def test_hash_e_urls(self):
        profile = mail.gravatar_profile("  Pablo@Example.com ")
        expected = hashlib.md5(b"pablo@example.com").hexdigest()
        self.assertEqual(profile["hash"], expected)
        self.assertEqual(profile["profile_url"], f"https://gravatar.com/{expected}")
        self.assertEqual(profile["avatar_url"], f"https://www.gravatar.com/avatar/{expected}")

    def test_email_invalido(self):
        self.assertRaises(ValidationError, mail.gravatar_profile, "sem-arroba")


if __name__ == "__main__":
    unittest.main()
