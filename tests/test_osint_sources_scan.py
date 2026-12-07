"""Testes do scan de internet (área 6) — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: o ``FETCH`` do módulo é substituído por
um stub que devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_scan as scan
from garbage_intel.net import FetchResult

_ALL_KEYS = {
    "CENSYS_API_ID": "test-id",
    "CENSYS_API_SECRET": "test-secret",
    "NETLAS_API_KEY": "test-netlas",
    "LEAKIX_API_KEY": "test-leakix",
    "FOFA_API_KEY": "test-fofa",
    "ZOOMEYE_API_KEY": "test-zoomeye",
    "BINARYEDGE_API_KEY": "test-binaryedge",
    "ONYPHE_API_KEY": "test-onyphe",
    "CRIMINALIP_API_KEY": "test-criminalip",
    "FULLHUNT_API_KEY": "test-fullhunt",
    "SHODAN_API_KEY": "test-shodan",
}


def _response(
    payload,
    status: int = 200,
    url: str = "https://example.invalid/x",
    headers: dict[str, str] | None = None,
) -> FetchResult:
    if isinstance(payload, (dict, list)):
        body = json.dumps(payload).encode("utf-8")
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = b""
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


def _stub_factory(routes: dict[str, FetchResult]):
    """Stub de FETCH que responde por substring da URL."""

    def stub(url: str, **kwargs):
        for needle, result in routes.items():
            if needle in url:
                return result
        return _response({}, status=404, url=url)

    return stub


class ScanTestCase(unittest.TestCase):
    """Base: instala as chaves falsas e o stub de FETCH."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, _ALL_KEYS, clear=False)
        self._env.start()
        self._original_fetch = scan.FETCH
        self.addCleanup(self._env.stop)
        self.addCleanup(setattr, scan, "FETCH", self._original_fetch)

    def install(self, routes: dict[str, FetchResult]):
        scan.FETCH = _stub_factory(routes)


# ---------------------------------------------------------------------------
# Censys
# ---------------------------------------------------------------------------


class CensysTests(ScanTestCase):
    def test_host_search_sucesso(self):
        self.install(
            {
                "search.censys.io": _response(
                    {
                        "result": {
                            "total": 1,
                            "hits": [
                                {
                                    "ip": "93.184.216.34",
                                    "services": [
                                        {"port": 443, "service_name": "HTTPS", "transport_protocol": "TCP"}
                                    ],
                                    "autonomous_system": {"asn": 15133, "name": "EDGECAST"},
                                    "location": {"country": "US", "city": "Los Angeles"},
                                }
                            ],
                        }
                    }
                )
            }
        )
        result = scan.censys_host_search("services.service_name: HTTPS")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "censys")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["hosts"][0]["ip"], "93.184.216.34")
        self.assertEqual(result["hosts"][0]["services"][0]["port"], 443)
        self.assertEqual(result["hosts"][0]["asn"], 15133)

    def test_cert_search_sucesso(self):
        self.install(
            {
                "search.censys.io": _response(
                    {
                        "result": {
                            "total": 1,
                            "hits": [
                                {
                                    "fingerprint_sha256": "aa" * 32,
                                    "parsed": {
                                        "names": ["example.com"],
                                        "issuer": {"organization": ["DigiCert Inc"]},
                                        "validity": {"start": "2025-01-01T00:00:00Z", "end": "2026-01-01T00:00:00Z"},
                                    },
                                }
                            ],
                        }
                    }
                )
            }
        )
        result = scan.censys_cert_search("names: example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["certificates"][0]["names"], ["example.com"])
        self.assertEqual(result["certificates"][0]["issuer"], "DigiCert Inc")
        self.assertEqual(result["certificates"][0]["not_after"], "2026-01-01T00:00:00Z")

    def test_rate_limit_429_com_retry_after(self):
        self.install(
            {"search.censys.io": _response({}, status=429, headers={"retry-after": "60"})}
        )
        result = scan.censys_host_search("services.service_name: HTTP")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertIn("429", result["error"])

    def test_http_403(self):
        self.install({"search.censys.io": _response({}, status=403)})
        result = scan.censys_host_search("services.service_name: HTTP")
        self.assertFalse(result["ok"])
        self.assertIn("403", result["error"])

    def test_json_invalido(self):
        self.install({"search.censys.io": _response("{não é json", status=200)})
        result = scan.censys_host_search("services.service_name: HTTP")
        self.assertFalse(result["ok"])
        self.assertIn("JSON inválido", result["error"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.censys_host_search("services.service_name: HTTP")
        self.assertFalse(result["ok"])
        self.assertIn("CENSYS_API_ID", result["error"])

    def test_consulta_vazia(self):
        with self.assertRaises(ValidationError):
            scan.censys_host_search("   ")

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            scan.censys_host_search("x", limit=0)
        with self.assertRaises(ValidationError):
            scan.censys_host_search("x", limit=101)


# ---------------------------------------------------------------------------
# Netlas
# ---------------------------------------------------------------------------


class NetlasTests(ScanTestCase):
    def test_host_search_sucesso(self):
        self.install(
            {
                "app.netlas.io": _response(
                    {
                        "count": 1,
                        "items": [
                            {
                                "ip": "93.184.216.34",
                                "ports": [{"port": 80, "protocol": "tcp", "status": "open"}],
                                "domains": ["example.com"],
                                "tags": [{"name": "http"}],
                            }
                        ],
                    }
                )
            }
        )
        result = scan.netlas_host_search("http.title:login")
        self.assertTrue(result["ok"])
        self.assertEqual(result["hosts"][0]["ip"], "93.184.216.34")
        self.assertEqual(result["hosts"][0]["domains"], ["example.com"])
        self.assertEqual(result["hosts"][0]["tags"], ["http"])

    def test_ip_info_sucesso(self):
        self.install(
            {
                "app.netlas.io": _response(
                    {
                        "ports": [{"port": 22, "protocol": "tcp", "status": "open"}],
                        "domains": [],
                        "whois": {"asn": "AS15133"},
                        "tags": [],
                    }
                )
            }
        )
        result = scan.netlas_ip_info("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["ip"], "93.184.216.34")
        self.assertEqual(result["whois"]["asn"], "AS15133")

    def test_rate_limit_429(self):
        self.install({"app.netlas.io": _response({}, status=429, headers={"retry-after": "30"})})
        result = scan.netlas_host_search("http.title:login")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            scan.netlas_ip_info("999.1.1.1")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.netlas_ip_info("8.8.8.8")
        self.assertFalse(result["ok"])
        self.assertIn("NETLAS_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# LeakIX
# ---------------------------------------------------------------------------


class LeakixTests(ScanTestCase):
    def test_services_sucesso(self):
        self.install(
            {
                "leakix.net": _response(
                    [
                        {
                            "host": "example.com",
                            "ip": "93.184.216.34",
                            "port": 443,
                            "protocol": "https",
                            "service": "http",
                            "software": {"name": "nginx"},
                            "summary": "nginx exposto",
                            "tags": ["web"],
                        }
                    ]
                )
            }
        )
        result = scan.leakix_services("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["services"][0]["software"], "nginx")
        self.assertEqual(result["services"][0]["port"], 443)

    def test_subdomains_sucesso(self):
        self.install({"leakix.net": _response([{"subdomain": "www.example.com"}, {"subdomain": "api.example.com"}])})
        result = scan.leakix_subdomains("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["subdomains"], ["www.example.com", "api.example.com"])

    def test_http_404(self):
        self.install({"leakix.net": _response({}, status=404)})
        result = scan.leakix_services("example.com")
        self.assertFalse(result["ok"])
        self.assertIn("404", result["error"])

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            scan.leakix_subdomains("não-é-domínio")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.leakix_services("example.com")
        self.assertFalse(result["ok"])
        self.assertIn("LEAKIX_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# FOFA
# ---------------------------------------------------------------------------


class FofaTests(ScanTestCase):
    def test_search_sucesso(self):
        self.install(
            {
                "fofa.info": _response(
                    {
                        "error": False,
                        "size": 1,
                        "fields": "host,ip,port,protocol,title,domain",
                        "results": [["93.184.216.34:80", "93.184.216.34", "80", "http", "Example", "example.com"]],
                    }
                )
            }
        )
        result = scan.fofa_search('app="Apache"')
        self.assertTrue(result["ok"])
        self.assertEqual(result["results"][0]["ip"], "93.184.216.34")
        self.assertEqual(result["results"][0]["title"], "Example")
        self.assertEqual(result["results"][0]["port"], "80")

    def test_erro_da_api(self):
        self.install({"fofa.info": _response({"error": True, "errmsg": "insufficient credits"})})
        result = scan.fofa_search('app="Apache"')
        self.assertFalse(result["ok"])
        self.assertIn("insufficient credits", result["error"])

    def test_rate_limit_429(self):
        self.install({"fofa.info": _response({}, status=429)})
        result = scan.fofa_search('app="Apache"')
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertNotIn("retry_after", result)

    def test_consulta_vazia(self):
        with self.assertRaises(ValidationError):
            scan.fofa_search("")


# ---------------------------------------------------------------------------
# ZoomEye
# ---------------------------------------------------------------------------


class ZoomeyeTests(ScanTestCase):
    def test_host_search_sucesso(self):
        self.install(
            {
                "api.zoomeye.org": _response(
                    {
                        "total": 1,
                        "matches": [
                            {
                                "ip": "93.184.216.34",
                                "portinfo": {
                                    "port": 80,
                                    "service": "http",
                                    "banner": "HTTP/1.1 200 OK",
                                    "app": "Apache",
                                    "version": "2.4",
                                },
                                "geoinfo": {"country": {"names": {"en": "United States"}}},
                            }
                        ],
                    }
                )
            }
        )
        result = scan.zoomeye_host_search('app:"Apache"')
        self.assertTrue(result["ok"])
        self.assertEqual(result["matches"][0]["app"], "Apache")
        self.assertEqual(result["matches"][0]["country"], "United States")

    def test_http_401(self):
        self.install({"api.zoomeye.org": _response({}, status=401)})
        result = scan.zoomeye_host_search('app:"Apache"')
        self.assertFalse(result["ok"])
        self.assertIn("401", result["error"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.zoomeye_host_search('app:"Apache"')
        self.assertFalse(result["ok"])
        self.assertIn("ZOOMEYE_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# BinaryEdge
# ---------------------------------------------------------------------------


class BinaryedgeTests(ScanTestCase):
    def test_host_search_sucesso(self):
        self.install(
            {
                "api.binaryedge.io": _response(
                    {
                        "total": 1,
                        "events": [
                            {
                                "target": {"ip": "93.184.216.34", "port": 80, "protocol": "tcp"},
                                "result": {"type": "webserver", "data": {"server": "nginx"}},
                            }
                        ],
                    }
                )
            }
        )
        result = scan.binaryedge_host_search("type:webserver")
        self.assertTrue(result["ok"])
        self.assertEqual(result["events"][0]["ip"], "93.184.216.34")
        self.assertEqual(result["events"][0]["type"], "webserver")

    def test_ip_info_sucesso(self):
        self.install(
            {
                "api.binaryedge.io": _response(
                    {
                        "ports": [{"port": 22, "protocol": "tcp"}],
                        "events": [{"type": "ssh", "port": 22}],
                    }
                )
            }
        )
        result = scan.binaryedge_ip_info("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["ports"][0]["port"], 22)

    def test_rate_limit_429(self):
        self.install({"api.binaryedge.io": _response({}, status=429, headers={"retry-after": "120"})})
        result = scan.binaryedge_ip_info("93.184.216.34")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "120")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            scan.binaryedge_ip_info("não-é-ip")


# ---------------------------------------------------------------------------
# ONYPHE
# ---------------------------------------------------------------------------


class OnypheTests(ScanTestCase):
    def test_search_sucesso(self):
        self.install(
            {
                "onyphe.io": _response(
                    {
                        "status": "ok",
                        "total": 1,
                        "results": [
                            {
                                "ip": "93.184.216.34",
                                "port": 443,
                                "protocol": "tcp",
                                "product": "nginx",
                                "domain": "example.com",
                                "country": "US",
                            }
                        ],
                    }
                )
            }
        )
        result = scan.onyphe_search("category:datascan")
        self.assertTrue(result["ok"])
        self.assertEqual(result["results"][0]["product"], "nginx")
        self.assertEqual(result["results"][0]["ip"], "93.184.216.34")

    def test_ip_summary_sucesso(self):
        self.install(
            {
                "onyphe.io": _response(
                    {"results": {"ports": [80, 443], "products": ["nginx"], "asn": "AS15133", "country": "US"}}
                )
            }
        )
        result = scan.onyphe_ip_summary("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["ports"], [80, 443])
        self.assertEqual(result["asn"], "AS15133")

    def test_http_500(self):
        self.install({"onyphe.io": _response({}, status=500)})
        result = scan.onyphe_search("category:datascan")
        self.assertFalse(result["ok"])
        self.assertIn("500", result["error"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.onyphe_search("category:datascan")
        self.assertFalse(result["ok"])
        self.assertIn("ONYPHE_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# Criminal IP
# ---------------------------------------------------------------------------


class CriminalipTests(ScanTestCase):
    def test_ip_report_sucesso(self):
        self.install(
            {
                "api.criminalip.io": _response(
                    {
                        "score": {"inbound": 85, "outbound": 10},
                        "is_vpn": False,
                        "is_tor": False,
                        "is_proxy": True,
                        "is_scanner": False,
                        "categories": ["scanning"],
                    }
                )
            }
        )
        result = scan.criminalip_ip_report("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["risk_score"], 85)
        self.assertTrue(result["is_proxy"])
        self.assertEqual(result["categories"], ["scanning"])

    def test_domain_report_sucesso(self):
        self.install(
            {
                "api.criminalip.io": _response(
                    {
                        "score": {"inbound": 20},
                        "ips": ["93.184.216.34"],
                        "categories": [],
                    }
                )
            }
        )
        result = scan.criminalip_domain_report("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(result["ips"], ["93.184.216.34"])

    def test_rate_limit_429(self):
        self.install({"api.criminalip.io": _response({}, status=429)})
        result = scan.criminalip_ip_report("93.184.216.34")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            scan.criminalip_domain_report("não-é-domínio")


# ---------------------------------------------------------------------------
# FullHunt
# ---------------------------------------------------------------------------


class FullhuntTests(ScanTestCase):
    def test_domain_attack_surface_sucesso(self):
        self.install(
            {
                "api.fullhunt.io": _response(
                    {
                        "hosts": [
                            {
                                "host": "www.example.com",
                                "ip": "93.184.216.34",
                                "ports": [80, 443],
                                "technologies": ["nginx"],
                            }
                        ]
                    }
                )
            }
        )
        result = scan.fullhunt_domain_attack_surface("example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["hosts"][0]["host"], "www.example.com")
        self.assertEqual(result["hosts"][0]["technologies"], ["nginx"])

    def test_ip_attack_surface_sucesso(self):
        self.install(
            {
                "api.fullhunt.io": _response(
                    {"ports": [80, 443], "technologies": ["nginx"], "hostnames": ["example.com"]}
                )
            }
        )
        result = scan.fullhunt_ip_attack_surface("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["hostnames"], ["example.com"])

    def test_http_403(self):
        self.install({"api.fullhunt.io": _response({}, status=403)})
        result = scan.fullhunt_domain_attack_surface("example.com")
        self.assertFalse(result["ok"])
        self.assertIn("403", result["error"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.fullhunt_ip_attack_surface("8.8.8.8")
        self.assertFalse(result["ok"])
        self.assertIn("FULLHUNT_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# IVRE (importação local, sem rede)
# ---------------------------------------------------------------------------


class IvreTests(unittest.TestCase):
    def test_import_lista_sucesso(self):
        data = [
            {
                "addr": "192.168.0.10",
                "hostnames": [{"name": "srv01.lan"}],
                "ports": [
                    {
                        "port": 22,
                        "protocol": "tcp",
                        "state_state": "open",
                        "service_name": "ssh",
                        "service_product": "OpenSSH",
                        "service_version": "8.9",
                    }
                ],
                "os": ["Linux"],
            }
        ]
        result = scan.ivre_import_export(data)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["hosts"][0]["ip"], "192.168.0.10")
        self.assertEqual(result["hosts"][0]["hostnames"], ["srv01.lan"])
        self.assertEqual(result["hosts"][0]["ports"][0]["service"], "ssh")
        self.assertEqual(result["hosts"][0]["ports"][0]["product"], "OpenSSH")

    def test_import_texto_json_e_dict_com_hosts(self):
        text = json.dumps({"hosts": [{"addr": "10.0.0.1", "ports": [], "hostnames": []}]})
        result = scan.ivre_import_export(text)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        result2 = scan.ivre_import_export({"hosts": [{"addr": "10.0.0.2", "ports": []}]})
        self.assertEqual(result2["hosts"][0]["ip"], "10.0.0.2")

    def test_import_descarta_entradas_sem_ip(self):
        result = scan.ivre_import_export([{"ports": []}, {"addr": "10.0.0.3", "ports": []}])
        self.assertEqual(result["count"], 1)

    def test_import_json_invalido(self):
        with self.assertRaises(ValidationError):
            scan.ivre_import_export("{não é json")

    def test_import_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            scan.ivre_import_export(42)
        with self.assertRaises(ValidationError):
            scan.ivre_import_export("")


# ---------------------------------------------------------------------------
# Shodan
# ---------------------------------------------------------------------------


class ShodanTests(ScanTestCase):
    def test_host_search_sucesso(self):
        self.install(
            {
                "api.shodan.io": _response(
                    {
                        "total": 1,
                        "matches": [
                            {
                                "ip_str": "93.184.216.34",
                                "port": 443,
                                "product": "nginx",
                                "version": "1.18",
                                "org": "Edgecast",
                                "asn": "AS15133",
                                "hostnames": ["example.com"],
                                "data": "HTTP/1.1 200 OK",
                                "vulns": {"CVE-2021-1234": {}},
                                "location": {"country_name": "United States"},
                            }
                        ],
                    }
                )
            }
        )
        result = scan.shodan_host_search("apache country:BR")
        self.assertTrue(result["ok"])
        self.assertEqual(result["matches"][0]["ip"], "93.184.216.34")
        self.assertEqual(result["matches"][0]["vulns"], ["CVE-2021-1234"])
        self.assertEqual(result["matches"][0]["product"], "nginx")

    def test_host_info_sucesso(self):
        self.install(
            {
                "api.shodan.io": _response(
                    {
                        "org": "Edgecast",
                        "os": "Linux",
                        "asn": "AS15133",
                        "hostnames": ["example.com"],
                        "ports": [80, 443],
                        "vulns": ["CVE-2021-1234"],
                        "data": [
                            {"port": 443, "product": "nginx", "version": "1.18", "data": "HTTP/1.1 200 OK", "vulns": {}}
                        ],
                    }
                )
            }
        )
        result = scan.shodan_host_info("93.184.216.34")
        self.assertTrue(result["ok"])
        self.assertEqual(result["org"], "Edgecast")
        self.assertEqual(result["ports"], [80, 443])
        self.assertEqual(result["services"][0]["port"], 443)

    def test_rate_limit_429_com_retry_after(self):
        self.install({"api.shodan.io": _response({}, status=429, headers={"retry-after": "15"})})
        result = scan.shodan_host_search("apache")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "15")

    def test_http_404(self):
        self.install({"api.shodan.io": _response({}, status=404)})
        result = scan.shodan_host_info("93.184.216.34")
        self.assertFalse(result["ok"])
        self.assertIn("404", result["error"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            scan.shodan_host_info("não-é-ip")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            result = scan.shodan_host_search("apache")
        self.assertFalse(result["ok"])
        self.assertIn("SHODAN_API_KEY", result["error"])


# ---------------------------------------------------------------------------
# Catálogo SOURCES e __all__
# ---------------------------------------------------------------------------


class CatalogTests(unittest.TestCase):
    def test_sources_cobre_todas_as_fontes(self):
        expected = {
            "censys",
            "netlas",
            "leakix",
            "fofa",
            "zoomeye",
            "binaryedge",
            "onyphe",
            "criminalip",
            "fullhunt",
            "ivre",
            "shodan",
        }
        self.assertEqual(set(scan.SOURCES), expected)
        for key, entry in scan.SOURCES.items():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_tier", entry)
            self.assertIn("functions", entry)
            self.assertTrue(entry["functions"])
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(scan, name, None)), f"{key}: {name} não existe")

    def test_all_cobre_funcoes_do_sources(self):
        listed = {name for entry in scan.SOURCES.values() for name in entry["functions"]}
        self.assertEqual(set(scan.__all__) - {"FETCH", "SOURCES"}, listed)


if __name__ == "__main__":
    unittest.main()
