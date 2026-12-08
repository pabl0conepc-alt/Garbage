"""Testes de CYBINT — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: o FETCH do módulo é substituído por um
stub que devolve ``FetchResult`` construído em memória, e as consultas
DNS usam um resolver falso. As chaves de API são valores falsos
definidos só durante os testes.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import socket
import sqlite3
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_cybint as cybint
from garbage_intel.net import FetchResult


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
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=text.encode("utf-8"),
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _bytes_response(
    body: bytes,
    status: int = 200,
    url: str = "https://example.invalid/x",
) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


class _Router:
    """Fetcher falso que casa a URL com o primeiro trecho registrado."""

    def __init__(self) -> None:
        self.routes: list[tuple[str, FetchResult]] = []
        self.calls: list[str] = []

    def add(self, needle: str, result: FetchResult) -> "_Router":
        self.routes.append((needle, result))
        return self

    def __call__(self, url: str, **kwargs) -> FetchResult:
        self.calls.append(url)
        for needle, result in self.routes:
            if needle in url:
                return result
        raise AssertionError(f"fetch inesperado: {url}")


def _gh_router(tree: list[dict], files: dict[str, bytes]) -> _Router:
    """Roteador para api.github.com + raw.githubusercontent.com."""
    router = _Router()
    router.add("/git/trees/", _response({"tree": tree, "truncated": False}))
    router.add("api.github.com/repos/", _response({"default_branch": "main"}))
    for path, body in files.items():
        router.add(
            f"/main/{path}",
            _bytes_response(body, url=f"https://raw.githubusercontent.com/x/y/main/{path}"),
        )
    return router


def _fake_resolver(mapping: dict[str, list[str]]):
    """Resolver DNS falso: nome → lista de IPs (ou gaierror)."""

    def resolve(name: str, port: int):
        if name not in mapping:
            raise socket.gaierror("Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[name]]

    return resolve


class TestThreatMiner(unittest.TestCase):
    def test_domain_whois_ok(self):
        fetch = _Router().add(
            "api.threatminer.org",
            _response({"status_code": "200", "results": [{"domain": "exemplo.com"}]}),
        )
        out = cybint.cybint_check_ioc_threatminer("exemplo.com", fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["results"][0]["domain"], "exemplo.com")

    def test_status_invalido(self):
        fetch = _Router().add(
            "api.threatminer.org",
            _response({"status_code": "404", "results": []}),
        )
        out = cybint.cybint_check_ioc_threatminer("exemplo.com", fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_kind_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_check_ioc_threatminer("x", kind="cert")


class TestStopForumSpam(unittest.TestCase):
    def test_ip_aparece(self):
        fetch = _Router().add(
            "api.stopforumspam.org",
            _response({"success": 1, "ip": {"appears": 1, "frequency": 12, "lastseen": "2026-01-01"}}),
        )
        out = cybint.cybint_check_ip_stopforumspam("1.2.3.4", fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertTrue(out["appears"])
        self.assertEqual(out["frequency"], 12)

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_check_ip_stopforumspam("nao-email", value_type="email")


class TestDnsBlocklists(unittest.TestCase):
    def test_surbl_listado(self):
        resolver = _fake_resolver({"mal.exemplo.com.multi.surbl.org": ["127.0.0.2"]})
        out = cybint.cybint_check_domain_surbl("mal.exemplo.com", resolver=resolver)
        self.assertTrue(out["listed"])
        self.assertEqual(out["matches"][0]["reason"], "phishing")

    def test_surbl_limpo(self):
        resolver = _fake_resolver({})
        out = cybint.cybint_check_domain_surbl("limpo.exemplo.com", resolver=resolver)
        self.assertFalse(out["listed"])

    def test_uribl_listado(self):
        resolver = _fake_resolver({"mal.exemplo.com.multi.uribl.com": ["127.0.0.4"]})
        out = cybint.cybint_check_domain_uribl("mal.exemplo.com", resolver=resolver)
        self.assertTrue(out["listed"])
        self.assertEqual(out["matches"][0]["reason"], "grey")

    def test_spamhaus_dbl(self):
        resolver = _fake_resolver({"mal.exemplo.com.dbl.spamhaus.org": ["127.0.1.6"]})
        out = cybint.cybint_check_domain_spamhaus_dbl("mal.exemplo.com", resolver=resolver)
        self.assertTrue(out["listed"])
        self.assertEqual(out["matches"][0]["reason"], "phishing")

    def test_spamhaus_zen(self):
        resolver = _fake_resolver({"4.3.2.1.zen.spamhaus.org": ["127.0.0.4", "127.0.0.10"]})
        out = cybint.cybint_check_ip_spamhaus_zen("1.2.3.4", resolver=resolver)
        self.assertTrue(out["listed"])
        reasons = {m["reason"] for m in out["matches"]}
        self.assertEqual(reasons, {"XBL", "PBL"})

    def test_zen_ipv6_rejeitado(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_check_ip_spamhaus_zen("2001:db8::1", resolver=_fake_resolver({}))


class TestCymruMhr(unittest.TestCase):
    def test_hash_conhecido(self):
        digest = "a" * 64
        fetch = _Router().add(
            "hash.cymru.com",
            _response({"hash": digest, "last_seen": "2026-01-02", "detection": 85}),
        )
        out = cybint.cybint_check_hash_cymru_mhr(digest, fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["detection"], 85)

    def test_hash_desconhecido_404(self):
        fetch = _Router().add("hash.cymru.com", _response({}, status=404))
        out = cybint.cybint_check_hash_cymru_mhr("b" * 32, fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_hash_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_check_hash_cymru_mhr("zzz")


class TestTalos(unittest.TestCase):
    def test_monta_url_e_registra_veredito(self):
        out = cybint.cybint_check_url_talos_reputation("1.2.3.4", verdict="malicious")
        self.assertTrue(out["ok"])
        self.assertIn("talosintelligence.com", out["lookup_url"])
        self.assertEqual(out["manual_verdict"], "malicious")

    def test_veredito_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_check_url_talos_reputation("x", verdict="talvez")


class TestFilescan(unittest.TestCase):
    def test_check_encontrado(self):
        digest = "c" * 64
        fetch = _Router().add(
            "filescan.io",
            _response({"flowId": "abc", "verdict": "malicious", "tags": ["trojan"]}),
        )
        out = cybint.cybint_check_indicator_filescan(digest, fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["verdict"], "malicious")

    def test_check_nao_encontrado(self):
        fetch = _Router().add("filescan.io", _response({}, status=404))
        out = cybint.cybint_check_indicator_filescan("d" * 64, fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_submit_sem_autorizacao(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_submit_filescan(url="https://exemplo.com/mal")

    def test_submit_url_ok(self):
        fetch = _Router().add(
            "filescan.io",
            _response({"flowId": "flow-1", "report_url": "https://filescan.io/r/flow-1"}),
        )
        env = dict(os.environ, FILESCAN_API_KEY="teste-filescan")
        with mock.patch.dict(os.environ, env, clear=False):
            out = cybint.cybint_submit_filescan(
                url="https://exemplo.com/mal", allow_submit=True, fetcher=fetch
            )
        self.assertTrue(out["ok"])
        self.assertEqual(out["flow_id"], "flow-1")

    def test_submit_sem_chave(self):
        env = {k: v for k, v in os.environ.items() if k != "FILESCAN_API_KEY"}
        with mock.patch.dict(os.environ, env, clear=True):
            out = cybint.cybint_submit_filescan(
                url="https://exemplo.com/mal", allow_submit=True, fetcher=_Router()
            )
        self.assertFalse(out["ok"])


class TestLocalIpChecks(unittest.TestCase):
    def test_firehol_casa_cidr(self):
        out = cybint.cybint_check_ip_firehol("10.0.0.5", ["10.0.0.0/24", "8.8.8.8"])
        self.assertTrue(out["listed"])
        self.assertEqual(out["matches"], ["10.0.0.0/24"])

    def test_ipsum_limpo(self):
        out = cybint.cybint_check_ip_ipsum("1.1.1.1", ["2.2.2.2"])
        self.assertFalse(out["listed"])

    def test_blocklistde_e_cins(self):
        self.assertTrue(cybint.cybint_check_ip_blocklistde("5.6.7.8", ["5.6.7.8"])["listed"])
        self.assertTrue(cybint.cybint_check_ip_cins_army("5.6.7.8", ["5.6.7.8"])["listed"])


class TestAggregate(unittest.TestCase):
    def test_score_ponderado(self):
        out = cybint.cybint_aggregate_ioc_verdict(
            "1.2.3.4",
            [
                {"source": "a", "listed": True, "weight": 3},
                {"source": "b", "listed": False, "weight": 1},
            ],
        )
        self.assertEqual(out["score"], 75)
        self.assertEqual(out["level"], "malicioso")
        self.assertEqual(out["sources_listed"], ["a"])

    def test_lista_vazia(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_aggregate_ioc_verdict("x", [])

class TestSyncFeeds(unittest.TestCase):
    def test_phishing_database(self):
        fetch = (
            _Router()
            .add("phishing-domains-ACTIVE", _text_response("mal1.exemplo.com\nmal2.exemplo.com\n"))
            .add("phishing-domains-INACTIVE", _text_response("velho.exemplo.com\n"))
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "feeds.db")
            out = cybint.cybint_sync_phishing_database(db_path=db, fetcher=fetch)
            self.assertTrue(out["ok"])
            self.assertEqual(out["total"], 3)
            conn = sqlite3.connect(db)
            rows = conn.execute("SELECT COUNT(*) FROM phishing_database").fetchone()[0]
            conn.close()
            self.assertEqual(rows, 3)

    def test_firehol_lists(self):
        fetch = _Router().add(
            "iplists.firehol.org",
            _text_response("# comentario\n10.0.0.0/24\n8.8.8.8\n"),
        )
        out = cybint.cybint_sync_firehol_lists(fetcher=fetch)
        self.assertEqual(out["lists"], {"firehol_level1": 2})

    def test_ipsum_lists(self):
        fetch = _Router().add(
            "stamparm/ipsum",
            _text_response("# lista\n1.2.3.4\t5\n5.6.7.8\t2\n"),
        )
        out = cybint.cybint_sync_ipsum_lists(fetcher=fetch)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["entries"][0]["lists"], 5)

    def test_blocklistde_e_cins(self):
        fetch = _Router().add("lists.blocklist.de", _text_response("9.9.9.9\n"))
        out = cybint.cybint_sync_blocklistde(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        fetch = _Router().add("cinsscore.com", _text_response("9.9.9.9\n"))
        out = cybint.cybint_sync_cins_army(fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_etopen_rules(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = (
                'alert tcp any any -> any any (msg:"Teste"; classtype:trojan-activity; sid:1000001; rev:1;)\n'
                '# comentario\n'
            ).encode("utf-8")
            info = tarfile.TarInfo("emerging-all.rules")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        fetch = _Router().add("rules.emergingthreats.net", _bytes_response(buf.getvalue()))
        out = cybint.cybint_sync_etopen_rules(fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["rules"][0]["sid"], 1000001)
        self.assertEqual(out["by_class"], {"trojan-activity": 1})

    def test_etopen_tar_invalido(self):
        fetch = _Router().add("rules.emergingthreats.net", _bytes_response(b"nao-e-tar"))
        out = cybint.cybint_sync_etopen_rules(fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_misp_warninglists(self):
        tree = [
            {"path": "lists/abuse-ch/list.json", "type": "blob"},
            {"path": "lists/outra/list.json", "type": "blob"},
        ]
        files = {
            "lists/abuse-ch/list.json": json.dumps(
                {"name": "abuse-ch", "type": "string", "list": ["a", "b"]}
            ).encode("utf-8"),
            "lists/outra/list.json": json.dumps(
                {"name": "outra", "type": "string", "list": ["c"]}
            ).encode("utf-8"),
        }
        out = cybint.cybint_sync_misp_warninglists(fetcher=_gh_router(tree, files))
        self.assertEqual(out["lists_total"], 2)
        self.assertEqual(out["values_total"], 3)

    def test_misp_galaxy(self):
        tree = [{"path": "clusters/mitre-attack.json", "type": "blob"}]
        files = {
            "clusters/mitre-attack.json": json.dumps(
                {"name": "MITRE ATT&CK", "type": "attack-pattern", "values": [{"value": "T1001"}]}
            ).encode("utf-8")
        }
        out = cybint.cybint_sync_misp_galaxy(fetcher=_gh_router(tree, files))
        self.assertEqual(out["clusters_total"], 1)
        self.assertEqual(out["values_total"], 1)


class TestMatchFeeds(unittest.TestCase):
    def test_casa_ip_dominio_e_hash(self):
        feeds = {
            "firehol": ["10.0.0.0/24"],
            "phishing": ["mal.exemplo.com"],
            "hashes": ["a" * 64],
        }
        self.assertTrue(cybint.cybint_match_ioc_against_feeds("10.0.0.9", feeds)["matched"])
        self.assertTrue(cybint.cybint_match_ioc_against_feeds("sub.mal.exemplo.com", feeds)["matched"])
        self.assertTrue(cybint.cybint_match_ioc_against_feeds("a" * 64, feeds)["matched"])
        self.assertFalse(cybint.cybint_match_ioc_against_feeds("1.1.1.1", feeds)["matched"])

    def test_feeds_vazio(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_match_ioc_against_feeds("1.1.1.1", {})


class TestCveOrg(unittest.TestCase):
    def test_fetch_record(self):
        payload = {
            "cveMetadata": {"cveId": "CVE-2024-1234", "state": "PUBLISHED", "assignerShortName": "mitre"},
            "containers": {
                "cna": {
                    "descriptions": [{"value": "Falha de teste."}],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                    "references": [{"url": "https://exemplo.com/ref"}],
                }
            },
        }
        fetch = _Router().add("cveawg.mitre.org", _response(payload))
        out = cybint.cybint_fetch_cve_org_record("CVE-2024-1234", fetcher=fetch)
        self.assertTrue(out["ok"])
        self.assertEqual(out["descriptions"], ["Falha de teste."])
        self.assertEqual(out["references"], ["https://exemplo.com/ref"])

    def test_cve_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_fetch_cve_org_record("CVE-123")

    def test_search(self):
        payload = {
            "totalCount": 1,
            "cveRecords": [
                {
                    "cveMetadata": {"cveId": "CVE-2024-1234", "state": "PUBLISHED"},
                    "containers": {"cna": {"descriptions": [{"value": "Desc."}]}},
                }
            ],
        }
        fetch = _Router().add("cveawg.mitre.org", _response(payload))
        out = cybint.cybint_search_cve_org(keyword="teste", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["records"][0]["cve_id"], "CVE-2024-1234")

    def test_search_sem_filtro(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_search_cve_org(fetcher=_Router())


class TestCvefeed(unittest.TestCase):
    def test_lookup_cve(self):
        fetch = _Router().add(
            "cvefeed.io",
            _response({"cve_id": "CVE-2024-1234", "severity": "HIGH", "description": "d"}),
        )
        out = cybint.cybint_search_cvefeed(cve_id="CVE-2024-1234", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["severity"], "HIGH")

    def test_cveql(self):
        fetch = _Router().add(
            "cvefeed.io",
            _response({"count": 2, "results": [{"cve_id": "CVE-2024-1"}, {"cve_id": "CVE-2024-2"}]}),
        )
        out = cybint.cybint_search_cvefeed(cveql="severity = HIGH", fetcher=fetch)
        self.assertEqual(out["count"], 2)

    def test_sem_argumento(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_search_cvefeed(fetcher=_Router())


class TestProjectZero(unittest.TestCase):
    def test_csv(self):
        text = "CVE,Vendor,Product,Date added,Description,Discovered by\nCVE-2024-1,Acme,Prod,2024-01-01,Desc,Equipe\n"
        fetch = _Router().add("googleprojectzero.github.io", _text_response(text))
        out = cybint.cybint_fetch_project_zero_itw(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["entries"][0]["vendor"], "Acme")


class TestDistroTrackers(unittest.TestCase):
    def test_debian_por_cve(self):
        payload = {
            "openssl": {
                "CVE-2024-1234": {"bookworm": {"status": "resolved", "fixed_version": "3.0.1"}},
                "CVE-2024-9999": {"bookworm": {"status": "open"}},
            }
        }
        fetch = _Router().add("security-tracker.debian.org", _response(payload))
        out = cybint.cybint_fetch_debian_tracker(cve_id="CVE-2024-1234", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["matches"][0]["package"], "openssl")

    def test_debian_sem_filtro(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_fetch_debian_tracker(fetcher=_Router())

    def test_arch_por_pacote(self):
        payload = {
            "groups": [
                {
                    "name": "AVG-1",
                    "issues": [
                        {"cve": "CVE-2024-1234", "pkgname": "curl", "severity": "High", "status": "Fixed", "fixed": "8.0", "affected": "7.0"}
                    ],
                }
            ]
        }
        fetch = _Router().add("security.archlinux.org", _response(payload))
        out = cybint.cybint_fetch_arch_tracker(package="curl", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["matches"][0]["group"], "AVG-1")

    def test_gentoo_glsa(self):
        listing = '<a href="glsa-202401-01.xml">glsa-202401-01.xml</a>'
        xml = """<glsa><title>Teste GLSA</title><affected><package>app-x</package></affected>
        <references><cve>CVE-2024-1234</cve></references></glsa>"""
        fetch = (
            _Router()
            .add("gitweb.gentoo.org/data/glsa.git/plain/glsa-202401-01.xml", _text_response(xml))
            .add("gitweb.gentoo.org/data/glsa.git/plain/", _text_response(listing))
        )
        out = cybint.cybint_fetch_gentoo_glsa(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["advisories"][0]["cves"], ["CVE-2024-1234"])

    def test_alpine_secdb(self):
        payload = {
            "packages": [
                {"pkg": {"name": "curl", "version": "8.0"}, "secfixes": {"8.1": ["CVE-2024-1234"]}}
            ]
        }
        fetch = _Router().add("secdb.alpinelinux.org", _response(payload))
        out = cybint.cybint_fetch_alpine_secdb(package="curl", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_alpine_release_invalida(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_fetch_alpine_secdb(release="x", fetcher=_Router())


class TestMsrcMozillaCisa(unittest.TestCase):
    def test_msrc_cvrf_lista(self):
        fetch = _Router().add(
            "api.msrc.microsoft.com",
            _response({"value": [{"ID": "2024-Jan", "DocumentTitle": "Jan"}]}),
        )
        out = cybint.cybint_fetch_msrc_cvrf(fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_msrc_cvrf_um(self):
        payload = {"cvrfdoc": {"DocumentTitle": "T", "DocumentTracking": {"ID": "2024-Jan"}, "Vulnerability": [{"CVE": "CVE-2024-1"}]}}
        fetch = _Router().add("api.msrc.microsoft.com", _response(payload))
        out = cybint.cybint_fetch_msrc_cvrf(cvrf_id="2024-Jan", fetcher=fetch)
        self.assertEqual(out["title"], "T")

    def test_msrc_sug_exploited(self):
        payload = {"value": [{"cveNumber": "CVE-2024-1", "exploited": True, "productName": "Windows", "severity": "Critical", "cvssScore": 9.8}]}
        fetch = _Router().add("api.msrc.microsoft.com", _response(payload))
        out = cybint.cybint_fetch_msrc_sug(exploited=True, fetcher=fetch)
        self.assertTrue(out["entries"][0]["exploited"])

    def test_mozilla_mfsa(self):
        payload = {"advisories": [{"id": "MFSA-2024-1", "title": "T", "announced": "2024-01-01", "impact": "high", "products": ["Firefox"], "cves": ["CVE-2024-1"]}]}
        fetch = _Router().add("mozilla.org", _response(payload))
        out = cybint.cybint_fetch_mozilla_mfsa(fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_cisa_rss(self):
        rss = """<?xml version="1.0"?><rss><channel>
        <item><title>Advisory 1</title><link>https://cisa.gov/a1</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate><description>d</description></item>
        </channel></rss>"""
        fetch = _Router().add("cisa.gov", _text_response(rss))
        out = cybint.cybint_fetch_cisa_advisories_rss(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["advisories"][0]["title"], "Advisory 1")

    def test_cisa_ics_rss(self):
        rss = """<?xml version="1.0"?><rss><channel>
        <item><title>ICS 1</title><link>https://cisa.gov/i1</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>
        </channel></rss>"""
        fetch = _Router().add("cisa.gov", _text_response(rss))
        out = cybint.cybint_fetch_cisa_ics_advisories_rss(fetcher=fetch)
        self.assertEqual(out["count"], 1)


class TestOwaspEolScore(unittest.TestCase):
    def test_owasp_top10(self):
        fetch = (
            _Router()
            .add("Top_10_2021", _response([{"id": "A01", "name": "Broken Access Control"}]))
            .add("API_Security_Top_10_2023", _response({"items": [{"id": "API1", "name": "Broken Object Level Authorization"}]}))
        )
        out = cybint.cybint_fetch_owasp_top10(fetcher=fetch)
        self.assertEqual(out["lists"]["top10_2021"]["count"], 1)
        self.assertEqual(out["lists"]["api_top10_2023"]["count"], 1)

    def test_eol(self):
        payload = {"result": [{"cycle": "3.12", "eol": "2028-10-31", "support": "2027-04-01", "latest": "3.12.1"}]}
        fetch = _Router().add("endoflife.date", _response(payload))
        out = cybint.cybint_check_product_eol("python", fetcher=fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["eol"], "2028-10-31")

    def test_eol_nao_encontrado(self):
        fetch = _Router().add("endoflife.date", _response({}, status=404))
        out = cybint.cybint_check_product_eol("naoexiste", fetcher=fetch)
        self.assertFalse(out["found"])

    def test_score_prioridade(self):
        out = cybint.cybint_score_cve_priority(
            "CVE-2024-1234", kev=True, epss=0.9, ssvc="act", in_the_wild=True, cvss=9.8
        )
        self.assertEqual(out["score"], 100)
        self.assertEqual(out["level"], "crítica")

    def test_score_epss_invalido(self):
        with self.assertRaises(ValidationError):
            cybint.cybint_score_cve_priority("CVE-2024-1234", epss=2.0)


class TestEcosystemDbs(unittest.TestCase):
    def test_ssvc_models(self):
        tree = [{"path": "data/json/decision_points.json", "type": "blob"}]
        files = {"data/json/decision_points.json": json.dumps({"version": "1.0"}).encode("utf-8")}
        out = cybint.cybint_fetch_ssvc_models(fetcher=_gh_router(tree, files))
        self.assertEqual(out["count"], 1)

    def test_veris_vocab(self):
        tree = [{"path": "veris/veris.json", "type": "blob"}]
        files = {"veris/veris.json": json.dumps({"version": "1.0"}).encode("utf-8")}
        out = cybint.cybint_fetch_veris_vocab(fetcher=_gh_router(tree, files))
        self.assertEqual(out["count"], 1)

    def test_safety_db(self):
        payload = {"requests": [{"id": "1", "cve": "CVE-2024-1", "specs": ["<2.0"]}]}
        fetch = _Router().add("pyupio/safety-db", _response(payload))
        out = cybint.cybint_fetch_safety_db(package="requests", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["entries"][0]["cve"], "CVE-2024-1")

    def test_ruby_advisory_db(self):
        tree = [{"path": "gems/rails/CVE-2024-1.yml", "type": "blob"}]
        yml = "gem: rails\ncve: CVE-2024-1\ntitle: Falha\n date: 2024-01-01\n".encode("utf-8")
        out = cybint.cybint_fetch_ruby_advisory_db(gem="rails", fetcher=_gh_router(tree, {"gems/rails/CVE-2024-1.yml": yml}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["entries"][0]["cve"], "CVE-2024-1")

    def test_friendsofphp(self):
        tree = [{"path": "vendor/pkg/CVE-2024-1.yaml", "type": "blob"}]
        yml = "cve: CVE-2024-1\ntitle: Falha\n".encode("utf-8")
        out = cybint.cybint_fetch_friends_of_php_advisories(
            package="vendor/pkg", fetcher=_gh_router(tree, {"vendor/pkg/CVE-2024-1.yaml": yml})
        )
        self.assertEqual(out["count"], 1)

    def test_rustsec_db(self):
        tree = [{"path": "crates/serde/RUSTSEC-2024-1.md", "type": "blob"}]
        md = "```toml\n[advisory]\nid = \"RUSTSEC-2024-1\"\npackage = \"serde\"\ntitle = \"Falha\"\ndate = \"2024-01-01\"\n```\n".encode("utf-8")
        out = cybint.cybint_fetch_rustsec_db(
            crate="serde", fetcher=_gh_router(tree, {"crates/serde/RUSTSEC-2024-1.md": md})
        )
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["advisories"][0]["id"], "RUSTSEC-2024-1")

    def test_go_vulndb(self):
        index = [{"id": "GO-2024-1", "modules": ["example.com/mod"]}]
        detail = {"id": "GO-2024-1", "summary": "Falha"}
        fetch = (
            _Router()
            .add("vuln.go.dev/index.json", _response(index))
            .add("vuln.go.dev/ID/GO-2024-1.json", _response(detail))
        )
        out = cybint.cybint_fetch_go_vulndb(module="example.com/mod", fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["entries"][0]["detail"]["summary"], "Falha")


class TestHtmlSearch(unittest.TestCase):
    def test_packetstorm(self):
        html = '<a href="https://packetstormsecurity.com/files/1/exploit">Exploit X</a>'
        fetch = _Router().add("packetstormsecurity.com", _text_response(html))
        out = cybint.cybint_search_packetstorm("teste", fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_cxsecurity(self):
        html = '<a href="https://cxsecurity.com/issue/WLB-20240101">Issue Y</a>'
        fetch = _Router().add("cxsecurity.com", _text_response(html))
        out = cybint.cybint_search_cxsecurity("teste", fetcher=fetch)
        self.assertEqual(out["count"], 1)

class TestDetectionSync(unittest.TestCase):
    def test_attack_stix(self):
        payload = {
            "objects": [
                {"type": "attack-pattern", "name": "Phishing", "external_references": [{"external_id": "T1566"}]},
                {"type": "intrusion-set", "name": "Grupo X"},
                {"type": "attack-pattern", "name": "Spearphishing", "external_references": [{"external_id": "T1566.001"}]},
            ]
        }
        fetch = _Router().add("attack-stix-data", _response(payload))
        out = cybint.cybint_sync_attack_stix(fetcher=fetch)
        self.assertEqual(out["by_type"]["attack-pattern"], 2)
        self.assertEqual(out["techniques"][0]["id"], "T1566")

    def test_capec(self):
        xml = """<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3">
        <Attack_Patterns><Attack_Pattern ID="1" Name="P1">
        <Related_Weaknesses><Related_Weakness CWE_ID="79"/></Related_Weaknesses>
        </Attack_Pattern></Attack_Patterns></Attack_Pattern_Catalog>"""
        fetch = _Router().add("capec.mitre.org", _bytes_response(xml.encode("utf-8")))
        out = cybint.cybint_sync_capec(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["patterns"][0]["cwe_ids"], ["79"])

    def test_cwe_zip(self):
        xml = """<Weakness_Catalog><Weaknesses>
        <Weakness ID="79" Name="XSS" Abstraction="Base" Status="Stable"/>
        </Weaknesses></Weakness_Catalog>"""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("cwec_v4.xml", xml)
        fetch = _Router().add("cwe.mitre.org", _bytes_response(buf.getvalue()))
        out = cybint.cybint_sync_cwe(fetcher=fetch)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["weaknesses"][0]["name"], "XSS")

    def test_cwe_zip_invalido(self):
        fetch = _Router().add("cwe.mitre.org", _bytes_response(b"nao-e-zip"))
        out = cybint.cybint_sync_cwe(fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_d3fend(self):
        payload = {
            "@graph": [
                {"@id": "d3f:1", "@type": ["d3f:DefensiveTechnique"], "rdfs:label": "Técnica", "d3f:definition": "def"},
                {"@id": "d3f:2", "@type": ["d3f:Other"], "rdfs:label": "Outro"},
            ]
        }
        fetch = _Router().add("d3fend.mitre.org", _response(payload))
        out = cybint.cybint_sync_d3fend(fetcher=fetch)
        self.assertEqual(out["count"], 1)

    def test_car_analytics(self):
        tree = [{"path": "analytics/test.json", "type": "blob"}]
        files = {"analytics/test.json": json.dumps({"id": "CAR-1", "name": "Teste"}).encode("utf-8")}
        out = cybint.cybint_sync_car_analytics(fetcher=_gh_router(tree, files))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["analytics"][0]["id"], "CAR-1")

    def test_atlas_stix(self):
        tree = [{"path": "dist/ATLAS.json", "type": "blob"}]
        files = {"dist/ATLAS.json": json.dumps({"objects": [{"type": "attack-pattern", "name": "Técnica ML"}]}).encode("utf-8")}
        out = cybint.cybint_sync_atlas_stix(fetcher=_gh_router(tree, files))
        self.assertEqual(out["by_type"]["attack-pattern"], 1)

    def test_sigma_rules(self):
        tree = [{"path": "rules/windows/test.yml", "type": "blob"}]
        yml = (
            "title: Teste Sigma\nid: 11111111-1111-1111-1111-111111111111\n"
            "status: test\nlevel: high\nlogsource:\n    product: windows\n    category: process_creation\n"
            "detection:\n    selection:\n        Image: cmd.exe\n"
        ).encode("utf-8")
        out = cybint.cybint_sync_sigma_rules(fetcher=_gh_router(tree, {"rules/windows/test.yml": yml}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["rules"][0]["level"], "high")
        self.assertEqual(out["rules"][0]["product"], "windows")
        self.assertEqual(out["by_level"], {"high": 1})

    def test_yara_forge(self):
        tree = [{"path": "packages/test.yar", "type": "blob"}]
        yar = 'rule TesteRegra {\n meta:\n  author = "Autor"\n  description = "desc"\n strings:\n  $a = "x"\n condition:\n  $a\n}\n'.encode("utf-8")
        out = cybint.cybint_sync_yara_forge(fetcher=_gh_router(tree, {"packages/test.yar": yar}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["rules"][0]["name"], "TesteRegra")

    def test_signature_base(self):
        tree = [
            {"path": "yara/test.yar", "type": "blob"},
            {"path": "iocs/ioc.csv", "type": "blob"},
        ]
        files = {
            "yara/test.yar": b'rule Base {\n meta:\n  author = "A"\n condition:\n  true\n}\n',
            "iocs/ioc.csv": b"1.2.3.4\n# comentario\nmal.exemplo.com\n",
        }
        out = cybint.cybint_sync_signature_base(fetcher=_gh_router(tree, files))
        self.assertEqual(out["rules_count"], 1)
        self.assertEqual(out["iocs_count"], 2)

    def test_nuclei_templates(self):
        tree = [{"path": "http/test.yaml", "type": "blob"}]
        yml = "id: test-template\ninfo:\n  name: Teste\n  severity: high\n  tags: test\n".encode("utf-8")
        out = cybint.cybint_sync_nuclei_templates(fetcher=_gh_router(tree, {"http/test.yaml": yml}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["by_severity"], {"high": 1})

    def test_elastic_rules(self):
        tree = [{"path": "rules/test.toml", "type": "blob"}]
        toml = '[rule]\nname = "Teste Elastic"\nrule_id = "aaaa"\n[[rule.threat]]\n[tactic]\nname = "Execution"\n'.encode("utf-8")
        out = cybint.cybint_sync_elastic_detection_rules(fetcher=_gh_router(tree, {"rules/test.toml": toml}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["rules"][0]["name"], "Teste Elastic")

    def test_atomic_red_team(self):
        tree = [{"path": "atomics/T1001/T1001.yaml", "type": "blob"}]
        yml = "attack_technique: T1001\ndisplay_name: Teste Atomico\n".encode("utf-8")
        out = cybint.cybint_sync_atomic_red_team(fetcher=_gh_router(tree, {"atomics/T1001/T1001.yaml": yml}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["tests"][0]["technique"], "T1001")

    def test_lolbas(self):
        tree = [{"path": "yml/OSBinaries/Cmd.yml", "type": "blob"}]
        yml = "Name: cmd.exe\nDescription: Shell do Windows\n".encode("utf-8")
        out = cybint.cybint_lookup_lolbas("cmd", fetcher=_gh_router(tree, {"yml/OSBinaries/Cmd.yml": yml}))
        self.assertTrue(out["found"])
        self.assertEqual(out["entries"][0]["name"], "cmd.exe")

    def test_lolbas_nao_encontrado(self):
        out = cybint.cybint_lookup_lolbas("zzz", fetcher=_gh_router([], {}))
        self.assertFalse(out["found"])

    def test_gtfobins(self):
        tree = [{"path": "_gtfobins/curl.md", "type": "blob"}]
        md = "---\nfunctions:\n  file-download:\n    - description: x\n      code: |\n        curl x\n---\n### Shell\n".encode("utf-8")
        out = cybint.cybint_lookup_gtfobins("curl", fetcher=_gh_router(tree, {"_gtfobins/curl.md": md}))
        self.assertTrue(out["found"])
        self.assertIn("Shell", out["functions"])

    def test_loldrivers(self):
        tree = [{"path": "yaml/driver.yaml", "type": "blob"}]
        yml = "KnownVulnerable: true\nDescription: Driver vulnerável\n".encode("utf-8")
        out = cybint.cybint_lookup_loldrivers("driver", fetcher=_gh_router(tree, {"yaml/driver.yaml": yml}))
        self.assertTrue(out["found"])
        self.assertEqual(out["entries"][0]["known_vulnerable"], "true")

    def test_metasploit_modules(self):
        tree = [{"path": "modules/exploits/test.rb", "type": "blob"}]
        rb = "'Description' => %q{Exploit de teste.},\n# CVE-2024-1234\n".encode("utf-8")
        out = cybint.cybint_search_metasploit_modules("test", fetcher=_gh_router(tree, {"modules/exploits/test.rb": rb}))
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["modules"][0]["cves"], ["CVE-2024-1234"])


class TestSigmaMatch(unittest.TestCase):
    def test_casa_linha(self):
        rules = [
            {"id": "r1", "title": "Cmd", "selection": {"Image": "cmd.exe", "CommandLine": "whoami"}}
        ]
        lines = [
            {"Image": "cmd.exe", "CommandLine": "whoami"},
            {"Image": "powershell.exe", "CommandLine": "whoami"},
            '{"Image": "cmd.exe", "CommandLine": "whoami"}',
        ]
        out = cybint.cybint_sigma_rule_match_log(lines, rules)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["matches"][0]["rule_id"], "r1")

    def test_regra_sem_selection(self):
        out = cybint.cybint_sigma_rule_match_log([{"a": "b"}], [{"id": "r"}])
        self.assertEqual(out["count"], 0)


class TestErrorHandling(unittest.TestCase):
    def test_http_429(self):
        fetch = _Router().add(
            "api.threatminer.org",
            _response({}, status=429, headers={"retry-after": "30"}),
        )
        out = cybint.cybint_check_ioc_threatminer("exemplo.com", fetcher=fetch)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 30)

    def test_http_500(self):
        fetch = _Router().add("api.threatminer.org", _response({}, status=500))
        out = cybint.cybint_check_ioc_threatminer("exemplo.com", fetcher=fetch)
        self.assertFalse(out["ok"])
        self.assertEqual(out["http_status"], 500)

    def test_json_invalido(self):
        fetch = _Router().add("api.threatminer.org", _text_response("nao-json"))
        out = cybint.cybint_check_ioc_threatminer("exemplo.com", fetcher=fetch)
        self.assertFalse(out["ok"])

    def test_sources_cobrem_funcoes(self):
        import json as _json

        with open("/home/hatch/workspace/garbeige-funcoes/xint/xint-manifest.json") as _f:
            manifest = _json.load(_f)
        wanted = {f["name"] for f in manifest["functions"] if f["module"] == "xint_cybint"}
        wanted.discard("cybint_fetch_vulnesis_vdb")  # fonte passou a exigir chave
        covered = set()
        for entry in cybint.SOURCES.values():
            covered.update(entry["functions"])
        self.assertEqual(wanted, covered)


if __name__ == "__main__":
    unittest.main()
