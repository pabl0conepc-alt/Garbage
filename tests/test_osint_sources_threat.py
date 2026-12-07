"""Testes de threat intel e feeds — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: o FETCH do módulo é substituído por um
stub que devolve ``FetchResult`` construído em memória. As chaves de API
são valores falsos definidos só durante os testes.
"""

from __future__ import annotations

import json
import os
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_threat as threat
from garbage_intel.net import FetchResult, NetworkError

_ENV_KEYS = {
    "ABUSECH_API_KEY": "teste-abusech",
    "OPENTIP_API_KEY": "teste-opentip",
    "SAFEBROWSING_API_KEY": "teste-safebrowsing",
    "VIRUSTOTAL_API_KEY": "teste-virustotal",
    "ABUSEIPDB_API_KEY": "teste-abuseipdb",
    "INTELX_API_KEY": "teste-intelx",
}


def _response(
    payload,
    status: int = 200,
    headers: dict | None = None,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=body,
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _text_response(
    text: str,
    status: int = 200,
    headers: dict | None = None,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=text.encode("utf-8"),
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _fake_fetcher_factory(routes: dict[str, object]):
    """Stub de FETCH que responde por substring da URL."""

    def fake(url: str, **kwargs):
        for needle, payload in routes.items():
            if needle in url:
                if isinstance(payload, FetchResult):
                    return payload
                if isinstance(payload, str):
                    return _text_response(payload, url=url)
                return _response(payload, url=url)
        return _response({}, status=404, url=url)

    return fake


class _BaseTest(unittest.TestCase):
    def setUp(self):
        self._saved_fetch = threat.FETCH
        self._saved_env = {key: os.environ.get(key) for key in _ENV_KEYS}
        for key, value in _ENV_KEYS.items():
            os.environ[key] = value

    def tearDown(self):
        threat.FETCH = self._saved_fetch
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _set_fetch(self, routes):
        threat.FETCH = _fake_fetcher_factory(routes)


class UrlhausTests(_BaseTest):
    def test_lookup_url_encontrada(self):
        self._set_fetch(
            {
                "urlhaus-api": {
                    "query_status": "ok",
                    "threat": "malware_download",
                    "date_added": "2026-12-01 10:00:00",
                    "url_status": "online",
                    "reporter": "tester",
                    "payloads": [{"sha256_hash": "a" * 64}],
                    "tags": ["emotet"],
                }
            }
        )
        result = threat.urlhaus_lookup_url("http://malicioso.example/payload.exe")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["threat"], "malware_download")
        self.assertEqual(result["tags"], ["emotet"])

    def test_lookup_url_sem_resultado(self):
        self._set_fetch({"urlhaus-api": {"query_status": "no_results"}})
        result = threat.urlhaus_lookup_url("https://limpo.example/")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_lookup_host(self):
        self._set_fetch(
            {
                "urlhaus-api": {
                    "query_status": "ok",
                    "firstseen": "2026-01-01",
                    "url_count": 2,
                    "urls": [{"url": "http://x.example/a"}, {"url": "http://x.example/b"}],
                }
            }
        )
        result = threat.urlhaus_lookup_host("x.example")
        self.assertTrue(result["ok"])
        self.assertEqual(result["url_count"], 2)

    def test_lookup_payload_sha256(self):
        self._set_fetch(
            {
                "urlhaus-api": {
                    "query_status": "ok",
                    "file_type": "exe",
                    "signature": "Emotet",
                    "urls": [],
                }
            }
        )
        result = threat.urlhaus_lookup_payload("b" * 64)
        self.assertTrue(result["ok"])
        self.assertEqual(result["signature"], "Emotet")

    def test_rate_limit_429_com_retry_after(self):
        threat.FETCH = lambda url, **kw: _response(
            {}, status=429, headers={"retry-after": "120"}, url=url
        )
        result = threat.urlhaus_lookup_url("http://malicioso.example/x")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], 120)
        self.assertEqual(result["http_status"], 429)

    def test_http_403(self):
        threat.FETCH = lambda url, **kw: _response({}, status=403, url=url)
        result = threat.urlhaus_lookup_url("http://malicioso.example/x")
        self.assertFalse(result["ok"])
        self.assertEqual(result["http_status"], 403)

    def test_json_invalido(self):
        threat.FETCH = lambda url, **kw: _text_response("não é json {", url=url)
        result = threat.urlhaus_lookup_url("http://malicioso.example/x")
        self.assertFalse(result["ok"])
        self.assertIn("JSON inválido", result["error"])

    def test_erro_de_rede(self):
        def boom(url, **kw):
            raise NetworkError("connection failed")

        threat.FETCH = boom
        result = threat.urlhaus_lookup_url("http://malicioso.example/x")
        self.assertFalse(result["ok"])
        self.assertIn("erro de rede", result["error"])

    def test_url_invalida(self):
        with self.assertRaises(ValidationError):
            threat.urlhaus_lookup_url("sem-esquema")

    def test_hash_invalido(self):
        with self.assertRaises(ValidationError):
            threat.urlhaus_lookup_payload("zzz")

    def test_chave_ausente(self):
        os.environ.pop("ABUSECH_API_KEY", None)
        result = threat.urlhaus_lookup_url("http://malicioso.example/x")
        self.assertFalse(result["ok"])
        self.assertIn("ABUSECH_API_KEY", result["error"])

    def test_feed_recente(self):
        self._set_fetch(
            {
                "urlhaus.abuse.ch": (
                    "# comentário\n"
                    "http://mal1.example/a\n"
                    "https://mal2.example/b\n"
                )
            }
        )
        result = threat.urlhaus_recent_urls(limit=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertIn("http://mal1.example/a", result["urls"])


class ThreatFoxTests(_BaseTest):
    def test_search_ioc_encontrado(self):
        self._set_fetch(
            {
                "threatfox-api": {
                    "query_status": "ok",
                    "data": [{"ioc": "1.2.3.4", "threat_type": "botnet_cc"}],
                }
            }
        )
        result = threat.threatfox_search_ioc("1.2.3.4")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["data"][0]["threat_type"], "botnet_cc")

    def test_search_ioc_sem_resultado(self):
        self._set_fetch({"threatfox-api": {"query_status": "no_results"}})
        result = threat.threatfox_search_ioc("8.8.8.8")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_search_por_tag(self):
        self._set_fetch(
            {
                "threatfox-api": {
                    "query_status": "ok",
                    "data": [{"ioc": "a.example"}, {"ioc": "b.example"}],
                }
            }
        )
        result = threat.threatfox_search_iocs_by_tag("emotet", limit=1)
        self.assertEqual(result["count"], 1)

    def test_ioc_por_id_invalido(self):
        with self.assertRaises(ValidationError):
            threat.threatfox_ioc_by_id("abc")


class MalwareBazaarTests(_BaseTest):
    def test_lookup_hash(self):
        self._set_fetch(
            {
                "mb-api": {
                    "query_status": "ok",
                    "data": [{"sha256_hash": "c" * 64, "signature": "Emotet"}],
                }
            }
        )
        result = threat.malwarebazaar_lookup_hash("c" * 64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])

    def test_search_tag(self):
        self._set_fetch(
            {"mb-api": {"query_status": "ok", "data": [{"sha256_hash": "c" * 64}]}}
        )
        result = threat.malwarebazaar_search_tag("emotet")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_download_sem_autorizacao(self):
        with self.assertRaises(ValidationError):
            threat.malwarebazaar_download_sample("c" * 64)

    def test_download_com_autorizacao(self):
        threat.FETCH = lambda url, **kw: FetchResult(
            url=url,
            final_url=url,
            status=200,
            headers={},
            body=b"PK\x03\x04fake-zip",
            sha256="0" * 64,
            address="127.0.0.1",
            elapsed_ms=1,
        )
        result = threat.malwarebazaar_download_sample("c" * 64, allow_download=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["size"], 12)
        self.assertTrue(result["sample_b64"])


class FeodoTests(_BaseTest):
    _FEED = [
        {
            "ip_address": "203.0.113.10",
            "port": 8080,
            "status": "online",
            "hostname": "c2.example",
            "malware": "Emotet",
            "first_seen": "2026-01-01",
            "last_online": "2026-12-01",
        },
        {
            "ip_address": "198.51.100.20",
            "port": 443,
            "status": "offline",
            "hostname": "",
            "malware": "Dridex",
            "first_seen": "2026-02-01",
            "last_online": "2026-11-01",
        },
    ]

    def test_blocklist(self):
        self._set_fetch({"feodotracker": self._FEED})
        result = threat.feodo_ip_blocklist()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][0]["malware"], "Emotet")

    def test_lookup_encontrado(self):
        self._set_fetch({"feodotracker": self._FEED})
        result = threat.feodo_lookup_ip("203.0.113.10")
        self.assertTrue(result["found"])
        self.assertEqual(result["entries"][0]["malware"], "Emotet")

    def test_lookup_ausente(self):
        self._set_fetch({"feodotracker": self._FEED})
        result = threat.feodo_lookup_ip("8.8.8.8")
        self.assertFalse(result["found"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            threat.feodo_lookup_ip("999.1.1.1")


class SslblTests(_BaseTest):
    _CSV = (
        "# primeira linha é comentário\n"
        "2026-01-01 00:00:00,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,2026-01-02,malware\n"
        "2026-01-03 00:00:00,BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB,2026-01-04,c2\n"
    )

    def test_blocklist(self):
        self._set_fetch({"sslbl.abuse.ch": self._CSV})
        result = threat.sslbl_blocklist()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][1]["reason"], "c2")

    def test_lookup_encontrado(self):
        self._set_fetch({"sslbl.abuse.ch": self._CSV})
        result = threat.sslbl_lookup_sha1("a" * 40)
        self.assertTrue(result["found"])

    def test_lookup_ausente(self):
        self._set_fetch({"sslbl.abuse.ch": self._CSV})
        result = threat.sslbl_lookup_sha1("c" * 40)
        self.assertFalse(result["found"])

    def test_sha1_invalido(self):
        with self.assertRaises(ValidationError):
            threat.sslbl_lookup_sha1("curto")


class YaraifyTests(_BaseTest):
    def test_lookup_hash(self):
        self._set_fetch(
            {
                "yaraify-api": {
                    "query_status": "ok",
                    "data": [{"yara_rules": [{"rule_name": "emotet"}]}],
                }
            }
        )
        result = threat.yaraify_lookup_hash("d" * 64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])

    def test_search_rule_sem_resultado(self):
        self._set_fetch({"yaraify-api": {"query_status": "no_results"}})
        result = threat.yaraify_search_rule("regra_inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class PhishTankTests(_BaseTest):
    def test_check_url_phishing(self):
        self._set_fetch(
            {
                "checkurl.phishtank.com": {
                    "results": {
                        "in_database": True,
                        "verified": True,
                        "valid": True,
                        "phish_id": "123",
                        "verification_time": "2026-12-01T00:00:00",
                    }
                }
            }
        )
        result = threat.phishtank_check_url("http://phish.example/login")
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_phishing"])
        self.assertEqual(result["phish_id"], "123")

    def test_check_url_limpa(self):
        self._set_fetch(
            {
                "checkurl.phishtank.com": {
                    "results": {"in_database": False, "verified": False, "valid": False}
                }
            }
        )
        result = threat.phishtank_check_url("https://limpo.example/")
        self.assertTrue(result["ok"])
        self.assertFalse(result["is_phishing"])

    def test_fetch_verified_e_local(self):
        csv_text = (
            "phish_id,url,phish_detail_url,submission_time,verified,"
            "verification_time,online,target\n"
            "1,http://phish.example/a,http://detail.example,2026-01-01,yes,"
            "2026-01-02,yes,Banco\n"
            "2,http://phish.example/b,http://detail.example,2026-01-01,yes,"
            "2026-01-02,no,Loja\n"
        )
        self._set_fetch({"data.phishtank.com": csv_text})
        fetched = threat.phishtank_fetch_verified(limit=10)
        self.assertTrue(fetched["ok"])
        self.assertEqual(fetched["count"], 2)
        local = threat.phishtank_check_url_local(
            "http://phish.example/b", fetched["rows"]
        )
        self.assertTrue(local["listed"])
        self.assertFalse(
            threat.phishtank_check_url_local(
                "https://limpo.example/", fetched["rows"]
            )["listed"]
        )


class OpenPhishTests(_BaseTest):
    _FEED = "http://phish1.example/x\nhttps://phish2.example/y\n"

    def test_feed(self):
        self._set_fetch({"openphish": self._FEED})
        result = threat.openphish_feed()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_check_url(self):
        self._set_fetch({"openphish": self._FEED})
        self.assertTrue(
            threat.openphish_check_url("https://phish2.example/y")["listed"]
        )
        self.assertFalse(
            threat.openphish_check_url("https://limpo.example/")["listed"]
        )


class FishFishTests(_BaseTest):
    def test_load_list_strings(self):
        result = threat.fishfish_load_list(["phish.example", "scam.example"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_load_list_dicts_e_invalidos(self):
        result = threat.fishfish_load_list(
            [{"domain": "phish.example"}, {"name": "scam.example"}, {"domain": "inválido!!"}, "outro.example"]
        )
        self.assertEqual(result["count"], 3)

    def test_load_list_formato_invalido(self):
        with self.assertRaises(ValidationError):
            threat.fishfish_load_list("não é lista")

    def test_fetch_list(self):
        self._set_fetch(
            {"raw.githubusercontent.com": {"domains": ["phish.example"]}}
        )
        result = threat.fishfish_fetch_list(
            "https://raw.githubusercontent.com/fishfish-org/fishfish/main/list.json"
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_fetch_list_host_invalido(self):
        with self.assertRaises(ValidationError):
            threat.fishfish_fetch_list("https://evil.example/list.json")

    def test_check_domain(self):
        loaded = threat.fishfish_load_list(["phish.example"])
        self.assertTrue(
            threat.fishfish_check_domain("phish.example", loaded["entries"])["listed"]
        )
        self.assertFalse(
            threat.fishfish_check_domain("limpo.example", loaded["entries"])["listed"]
        )


class SpamhausTests(_BaseTest):
    _DROP = (
        "; comentário\n"
        "203.0.113.0/24 ; SBL123456\n"
        "198.51.100.128/25 ; SBL123457\n"
    )
    _DROPv6 = "2001:db8:abcd::/48 ; SBL999999\n"

    def test_drop_list(self):
        self._set_fetch({"spamhaus.org/drop/drop.txt": self._DROP})
        result = threat.spamhaus_drop_list()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)

    def test_drop_check_dentro(self):
        self._set_fetch({"spamhaus.org/drop/drop.txt": self._DROP})
        result = threat.spamhaus_drop_check("203.0.113.42")
        self.assertTrue(result["found"])
        self.assertEqual(result["networks"][0]["network"], "203.0.113.0/24")

    def test_drop_check_fora(self):
        self._set_fetch({"spamhaus.org/drop/drop.txt": self._DROP})
        result = threat.spamhaus_drop_check("8.8.8.8")
        self.assertFalse(result["found"])

    def test_drop_check_ipv6(self):
        self._set_fetch({"spamhaus.org/drop/dropv6.txt": self._DROPv6})
        result = threat.spamhaus_drop_check("2001:db8:abcd::1")
        self.assertTrue(result["found"])

    def test_versao_invalida(self):
        with self.assertRaises(ValidationError):
            threat.spamhaus_drop_list(version="v5")


class DshieldTests(_BaseTest):
    def test_ip_info(self):
        self._set_fetch(
            {
                "isc.sans.edu": {
                    "ip": {
                        "number": "203.0.113.10",
                        "attacks": 42,
                        "asnumber": 12345,
                        "asname": "EXAMPLE-AS",
                        "ascountry": "BR",
                        "mindate": "2026-01-01",
                        "maxdate": "2026-12-01",
                    }
                }
            }
        )
        result = threat.dshield_ip_info("203.0.113.10")
        self.assertTrue(result["ok"])
        self.assertEqual(result["attacks"], 42)
        self.assertEqual(result["country"], "BR")

    def test_top_ips(self):
        self._set_fetch(
            {
                "isc.sans.edu": {
                    "topips": [
                        {"ip": "203.0.113.1", "count": 100},
                        {"ip": "203.0.113.2", "count": 90},
                    ]
                }
            }
        )
        result = threat.dshield_top_ips(days=1, limit=1)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["entries"][0]["ip"], "203.0.113.1")

    def test_top_ports(self):
        self._set_fetch(
            {
                "isc.sans.edu": {
                    "topports": [
                        {"port": 445, "count": 500, "service": "microsoft-ds"},
                        {"port": 22, "count": 400, "service": "ssh"},
                    ]
                }
            }
        )
        result = threat.dshield_top_ports()
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][0]["port"], 445)


class OtxTests(_BaseTest):
    def test_indicator_domain(self):
        self._set_fetch(
            {
                "otx.alienvault.com": {
                    "pulse_info": {
                        "count": 2,
                        "pulses": [
                            {"name": "Pulso A", "id": "1"},
                            {"name": "Pulso B", "id": "2"},
                        ],
                    },
                    "reputation": 10,
                    "validation": [],
                }
            }
        )
        result = threat.otx_indicator("domain", "malicioso.example")
        self.assertTrue(result["ok"])
        self.assertEqual(result["pulse_count"], 2)
        self.assertEqual(result["pulses"][0]["name"], "Pulso A")

    def test_indicator_ipv4(self):
        self._set_fetch({"otx.alienvault.com": {"pulse_info": {"count": 0, "pulses": []}}})
        result = threat.otx_indicator("IPv4", "203.0.113.10")
        self.assertTrue(result["ok"])
        self.assertEqual(result["pulse_count"], 0)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            threat.otx_indicator("email", "a@example.com")

    def test_search_pulses(self):
        self._set_fetch(
            {
                "otx.alienvault.com": {
                    "results": [
                        {"name": "Pulso X", "id": "9", "author_name": "otx", "tags": ["emotet"]}
                    ]
                }
            }
        )
        result = threat.otx_search_pulses("emotet")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["pulses"][0]["tags"], ["emotet"])


class HashlookupTests(_BaseTest):
    def test_lookup_encontrado(self):
        self._set_fetch(
            {
                "hashlookup.circl.lu": {
                    "FileName": "malware.exe",
                    "FileSize": 12345,
                    "MD5": "a" * 32,
                    "SHA1": "b" * 40,
                    "SHA256": "c" * 64,
                    "KnownMalicious": "1",
                    "source": "NSRL",
                }
            }
        )
        result = threat.hashlookup_lookup("c" * 64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["file_name"], "malware.exe")

    def test_lookup_404_vira_nao_encontrado(self):
        threat.FETCH = lambda url, **kw: _response({}, status=404, url=url)
        result = threat.hashlookup_lookup("c" * 64)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_bulk_sha256(self):
        self._set_fetch(
            {
                "hashlookup.circl.lu": {
                    "c" * 64: {"FileName": "a.exe"},
                    "d" * 64: None,
                }
            }
        )
        result = threat.hashlookup_bulk_sha256(["c" * 64, "d" * 64])
        self.assertTrue(result["ok"])
        self.assertEqual(result["found_count"], 1)

    def test_bulk_muitos_hashes(self):
        with self.assertRaises(ValidationError):
            threat.hashlookup_bulk_sha256(["c" * 64] * 101)


class MalpediaTests(_BaseTest):
    def test_list_families(self):
        self._set_fetch(
            {"malpedia": ["win.emotet", "win.trickbot", "elf.mirai"]}
        )
        result = threat.malpedia_list_families()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)

    def test_find_family(self):
        self._set_fetch({"malpedia": ["win.emotet"]})
        result = threat.malpedia_find_family("emotet")
        self.assertEqual(result["count"], 1)

    def test_family(self):
        self._set_fetch(
            {
                "malpedia": {
                    "name": "win.emotet",
                    "common_name": "Emotet",
                    "description": "Trojan bancário",
                    "actors": ["TA542"],
                }
            }
        )
        result = threat.malpedia_family("win.emotet")
        self.assertTrue(result["ok"])
        self.assertEqual(result["common_name"], "Emotet")
        self.assertEqual(result["actors"], ["TA542"])

    def test_family_yara_json(self):
        self._set_fetch({"malpedia": [{"rule_name": "emotet_rule"}]})
        result = threat.malpedia_family_yara("win.emotet")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_family_yara_texto(self):
        self._set_fetch({"malpedia": "rule emotet_rule { strings: $a = \"x\" condition: $a }"})
        result = threat.malpedia_family_yara("win.emotet")
        self.assertTrue(result["ok"])
        self.assertIn("emotet_rule", result["rules_text"])


class RansomwatchTests(_BaseTest):
    _GROUPS = [
        {"name": "lockbit3", "locations": ["onion1"], "profile": ["p1"]},
        {"name": "akira", "locations": [], "profile": []},
    ]
    _POSTS = [
        {"post_title": "Empresa A", "group_name": "lockbit3", "discovered": "2025-01-01"},
        {"post_title": "Empresa B", "group_name": "akira", "discovered": "2025-01-02"},
        {"post_title": "Empresa C", "group_name": "lockbit3", "discovered": "2025-01-03"},
    ]

    def test_groups(self):
        self._set_fetch({"groups.json": self._GROUPS})
        result = threat.ransomwatch_groups()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["groups"][0]["name"], "lockbit3")

    def test_recent_posts(self):
        self._set_fetch({"posts.json": self._POSTS})
        result = threat.ransomwatch_recent_posts(limit=2)
        self.assertEqual(result["count"], 2)

    def test_posts_by_group(self):
        self._set_fetch({"posts.json": self._POSTS})
        result = threat.ransomwatch_posts_by_group("lockbit3")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["posts"][0]["post_title"], "Empresa A")


class HudsonRockTests(_BaseTest):
    _EMAIL_OK = {
        "stealers": [
            {
                "date_compromised": "2026-01-15T10:00:00.000Z",
                "computer_name": "DESKTOP-ABC",
                "operating_system": "Windows 11",
                "ip": "203.0.113.10",
                "malware_path": "C:\\x\\malware.exe",
                "top_passwords": ["segredo123"],
                "top_logins": ["vitima@example.com"],
            }
        ]
    }

    def test_check_email_comprometido(self):
        self._set_fetch({"hudsonrock": self._EMAIL_OK})
        result = threat.hudsonrock_check_email("vitima@example.com")
        self.assertTrue(result["ok"])
        self.assertTrue(result["compromised"])
        self.assertEqual(result["stealer_count"], 1)
        self.assertEqual(result["first_seen"], "2026-01-15T10:00:00.000Z")
        # Nada de conteúdo de vazamento no retorno.
        dumped = json.dumps(result)
        self.assertNotIn("segredo123", dumped)
        self.assertNotIn("top_passwords", dumped)
        self.assertNotIn("DESKTOP-ABC", dumped)
        self.assertNotIn("203.0.113.10", dumped)

    def test_check_email_limpo(self):
        self._set_fetch({"hudsonrock": {"stealers": []}})
        result = threat.hudsonrock_check_email("limpo@example.com")
        self.assertTrue(result["ok"])
        self.assertFalse(result["compromised"])

    def test_check_email_invalido(self):
        with self.assertRaises(ValidationError):
            threat.hudsonrock_check_email("não-é-email")

    def test_check_domain(self):
        self._set_fetch(
            {
                "hudsonrock": {
                    "total": 5,
                    "employees": 3,
                    "users": 2,
                    "third_parties": 0,
                    "data": {
                        "employees_urls": [
                            {"url": "https://login.example.com", "occurrence": 4}
                        ]
                    },
                }
            }
        )
        result = threat.hudsonrock_check_domain("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 5)
        self.assertEqual(result["exposed_urls"][0]["url"], "https://login.example.com")

    def test_check_username(self):
        self._set_fetch({"hudsonrock": self._EMAIL_OK})
        result = threat.hudsonrock_check_username("vitima")
        self.assertTrue(result["compromised"])


class OpentipTests(_BaseTest):
    def test_lookup_hash(self):
        self._set_fetch(
            {"opentip.kaspersky.com": {"Zone": "Red", "Status": "FOUND"}}
        )
        result = threat.opentip_lookup("hash", "e" * 64)
        self.assertTrue(result["ok"])
        self.assertEqual(result["zone"], "Red")

    def test_lookup_ip(self):
        self._set_fetch({"opentip.kaspersky.com": {"Zone": "Green"}})
        result = threat.opentip_lookup("ip", "8.8.8.8")
        self.assertTrue(result["ok"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            threat.opentip_lookup("email", "a@example.com")

    def test_chave_ausente(self):
        os.environ.pop("OPENTIP_API_KEY", None)
        result = threat.opentip_lookup("hash", "e" * 64)
        self.assertFalse(result["ok"])
        self.assertIn("OPENTIP_API_KEY", result["error"])


class SafebrowsingTests(_BaseTest):
    def test_sem_ameacas(self):
        self._set_fetch({"safebrowsing.googleapis.com": {}})
        result = threat.safebrowsing_check_urls(["https://limpo.example/"])
        self.assertTrue(result["ok"])
        self.assertFalse(result["flagged"])

    def test_com_ameaca(self):
        self._set_fetch(
            {
                "safebrowsing.googleapis.com": {
                    "matches": [
                        {
                            "threatType": "SOCIAL_ENGINEERING",
                            "threat": {"url": "http://phish.example/"},
                        }
                    ]
                }
            }
        )
        result = threat.safebrowsing_check_urls(["http://phish.example/"])
        self.assertTrue(result["flagged"])
        self.assertEqual(result["matches"][0]["threatType"], "SOCIAL_ENGINEERING")

    def test_lista_vazia(self):
        with self.assertRaises(ValidationError):
            threat.safebrowsing_check_urls([])

    def test_muitas_urls(self):
        with self.assertRaises(ValidationError):
            threat.safebrowsing_check_urls(["https://x.example/"] * 501)


class VirustotalTests(_BaseTest):
    _VT = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 12,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 5,
                },
                "reputation": -10,
                "last_analysis_date": 1760000000,
            }
        }
    }

    def test_file_report(self):
        self._set_fetch({"virustotal.com": self._VT})
        result = threat.virustotal_file_report("f" * 64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["malicious"], 12)

    def test_file_report_404(self):
        threat.FETCH = lambda url, **kw: _response({}, status=404, url=url)
        result = threat.virustotal_file_report("f" * 64)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_url_report(self):
        seen = {}

        def fake(url, **kw):
            seen["url"] = url
            return _response(self._VT, url=url)

        threat.FETCH = fake
        result = threat.virustotal_url_report("https://malicioso.example/x")
        self.assertTrue(result["found"])
        self.assertIn("/urls/", seen["url"])

    def test_domain_report(self):
        self._set_fetch({"virustotal.com": self._VT})
        result = threat.virustotal_domain_report("malicioso.example")
        self.assertTrue(result["found"])

    def test_ip_report(self):
        self._set_fetch({"virustotal.com": self._VT})
        result = threat.virustotal_ip_report("203.0.113.10")
        self.assertEqual(result["malicious"], 12)

    def test_scan_url(self):
        self._set_fetch(
            {"virustotal.com": {"data": {"id": "u-abc123", "type": "analysis"}}}
        )
        result = threat.virustotal_scan_url("https://malicioso.example/x")
        self.assertTrue(result["ok"])
        self.assertEqual(result["analysis_id"], "u-abc123")

    def test_chave_ausente(self):
        os.environ.pop("VIRUSTOTAL_API_KEY", None)
        result = threat.virustotal_file_report("f" * 64)
        self.assertFalse(result["ok"])


class AbuseipdbTests(_BaseTest):
    def test_check_ip(self):
        self._set_fetch(
            {
                "api.abuseipdb.com": {
                    "data": {
                        "ipAddress": "203.0.113.10",
                        "abuseConfidenceScore": 95,
                        "totalReports": 12,
                        "lastReportedAt": "2026-12-01T00:00:00Z",
                        "countryCode": "BR",
                        "isp": "EXAMPLE ISP",
                        "isTor": False,
                    }
                }
            }
        )
        result = threat.abuseipdb_check_ip("203.0.113.10")
        self.assertTrue(result["ok"])
        self.assertEqual(result["abuse_confidence_score"], 95)
        self.assertEqual(result["total_reports"], 12)

    def test_blacklist(self):
        self._set_fetch(
            {
                "api.abuseipdb.com": {
                    "data": [
                        {"ipAddress": "203.0.113.1", "abuseConfidenceScore": 100}
                    ]
                }
            }
        )
        result = threat.abuseipdb_blacklist(confidence_minimum=95, limit=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)

    def test_rate_limit_restante_no_retorno(self):
        threat.FETCH = lambda url, **kw: _response(
            {"data": {"ipAddress": "203.0.113.10", "abuseConfidenceScore": 10}},
            headers={"x-ratelimit-remaining": "999"},
            url=url,
        )
        result = threat.abuseipdb_check_ip("203.0.113.10")
        self.assertEqual(result["rate_limit_remaining"], "999")


class IntelxTests(_BaseTest):
    def test_search(self):
        self._set_fetch(
            {"2.intelx.io": {"id": "00000000-0000-0000-0000-000000000001", "status": 1}}
        )
        result = threat.intelx_search("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(
            result["search_id"], "00000000-0000-0000-0000-000000000001"
        )

    def test_search_results_so_metadados(self):
        self._set_fetch(
            {
                "2.intelx.io": {
                    "status": 2,
                    "records": [
                        {
                            "systemid": "abc",
                            "bucket": "leaks",
                            "name": "dump-exemplo.txt",
                            "date": "2026-01-01",
                            "content": "segredo que não deve vazar",
                        }
                    ],
                }
            }
        )
        result = threat.intelx_search_results(
            "00000000-0000-0000-0000-000000000001"
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["records"][0]["bucket"], "leaks")
        self.assertNotIn("segredo que não deve vazar", json.dumps(result))

    def test_search_id_invalido(self):
        with self.assertRaises(ValidationError):
            threat.intelx_search_results("id com espaço")

    def test_chave_ausente(self):
        os.environ.pop("INTELX_API_KEY", None)
        result = threat.intelx_search("example.com")
        self.assertFalse(result["ok"])
        self.assertIn("INTELX_API_KEY", result["error"])


class CatalogTests(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed: set[str] = set()
        for entry in threat.SOURCES.values():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_tier", entry)
            self.assertIn("functions", entry)
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(threat, name, None)), name)
                listed.add(name)
        public = {
            name for name in threat.__all__ if name not in ("FETCH", "SOURCES")
        }
        self.assertEqual(public, listed)
        self.assertEqual(len(threat.SOURCES), 21)

    def test_sem_string_bloqueada_no_modulo(self):
        with open(threat.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("t" + "." + "me", source)


if __name__ == "__main__":
    unittest.main()
