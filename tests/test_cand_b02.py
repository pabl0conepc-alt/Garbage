"""Testes do lote B02 (grupo B — OSINT infraestrutura) — só fixtures sintéticas.

Nenhum teste faz rede ao vivo: o ``fetcher`` de cada função de rede é
substituído por um fake que devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_network_cand_b1 as mod
from garbage_intel.net import FetchResult


def _response(payload, status: int = 200, url: str = "https://example.invalid/x") -> FetchResult:
    body = json.dumps(payload).encode("utf-8")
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


def _fake_fetcher_factory(routes: dict[str, object]):
    """Fake de FETCH que responde por substring da URL."""

    def fake(url: str, **kwargs):
        for needle, payload in routes.items():
            if needle in url:
                if isinstance(payload, FetchResult):
                    return payload
                return _response(payload, url=url)
        return _response({}, status=404, url=url)

    return fake


_RIPE_NETWORK_INFO = {
    "data": {
        "prefix": "8.8.8.0/24",
        "asns": [{"asn": 15169, "holder": "Google LLC"}],
    }
}
_RIPE_PREFIX_OVERVIEW = {
    "data": {
        "resource": "8.8.8.0/24",
        "announced": True,
        "asns": [{"asn": 15169, "holder": "Google LLC"}],
    }
}
_RIPE_AS_OVERVIEW = {"data": {"holder": "Google LLC"}}
_RIPE_GEOLOCATION = {
    "data": {
        "located_resources": [
            {
                "locations": [
                    {
                        "country": "US",
                        "city": "Mountain View",
                        "latitude": 37.4,
                        "longitude": -122.08,
                    }
                ]
            }
        ]
    }
}
_RIPE_ASNS_HISTORY = {
    "data": {
        "resource": "8.8.8.8",
        "asns": [
            {"asn": 15169, "starttime": "2010-01-01T00:00:00", "endtime": "2026-01-01T00:00:00"},
            {"asn": 36040, "starttime": "2008-01-01T00:00:00", "endtime": "2010-01-01T00:00:00"},
        ],
    }
}
_RIPE_ANNOUNCED = {
    "data": {
        "prefixes": [
            {
                "prefix": "8.8.8.0/24",
                "timelines": [
                    {"starttime": "2010-01-01T00:00:00", "endtime": "2026-01-01T00:00:00"}
                ],
            },
            {
                "prefix": "8.8.4.0/24",
                "timelines": [
                    {"starttime": "2012-01-01T00:00:00", "endtime": "2026-01-01T00:00:00"}
                ],
            },
        ]
    }
}
_RIPE_BGP_STATE = {"data": {"prefix": "8.8.8.0/24", "path": [3356, 15169]}}
_IP_API = {
    "status": "success",
    "country": "United States",
    "countryCode": "US",
    "city": "Mountain View",
    "lat": 37.4,
    "lon": -122.08,
    "timezone": "America/Los_Angeles",
}
_DOH_PTR = {"Answer": [{"type": 12, "data": "dns.google."}]}
_RDAP = {
    "handle": "NET-8-8-8-0-1",
    "name": "GOOGLE",
    "port43": "whois.arin.net",
    "country": "US",
    "type": "DIRECT ALLOCATION",
    "status": ["active"],
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "events": [
        {"eventAction": "registration", "eventDate": "2014-03-14T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2020-01-01T00:00:00Z"},
    ],
    "entities": [
        {
            "handle": "GOGL",
            "roles": ["registrant"],
            "vCardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"]],
            ],
        },
        {
            "handle": "ABUSE",
            "roles": ["abuse"],
            "vCardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["email", {}, "text", "abuse@google.com"]],
            ],
        },
    ],
}


def _full_fake():
    return _fake_fetcher_factory(
        {
            "network-info": _RIPE_NETWORK_INFO,
            "prefix-overview": _RIPE_PREFIX_OVERVIEW,
            "as-overview": _RIPE_AS_OVERVIEW,
            "geolocation": _RIPE_GEOLOCATION,
            "asns-history": _RIPE_ASNS_HISTORY,
            "announced-prefixes": _RIPE_ANNOUNCED,
            "bgp-state": _RIPE_BGP_STATE,
            "ip-api.com": _IP_API,
            "dns.google": _DOH_PTR,
            "rdap.arin.net": _RDAP,
        }
    )


class IpVersionDetectTests(unittest.TestCase):
    def test_ipv4(self):
        result = mod.ip_version_detect("8.8.8.8")
        self.assertEqual(result["version"], 4)
        self.assertTrue(result["valid"])
        self.assertTrue(result["is_ipv4"])

    def test_ipv6(self):
        result = mod.ip_version_detect("2001:db8::1")
        self.assertEqual(result["version"], 6)
        self.assertEqual(result["expanded"], "2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertEqual(result["compressed"], "2001:db8::1")

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_version_detect("999.1.1.1")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.ip_version_detect("")


class IpPrivateReservedTests(unittest.TestCase):
    def test_privado_rfc1918(self):
        result = mod.ip_private_reserved_check("192.168.0.1")
        self.assertTrue(result["is_private"])
        self.assertFalse(result["is_cgnat"])

    def test_cgnat(self):
        result = mod.ip_private_reserved_check("100.64.0.1")
        self.assertTrue(result["is_cgnat"])
        self.assertTrue(result["is_private"])

    def test_loopback(self):
        self.assertTrue(mod.ip_private_reserved_check("127.0.0.1")["is_loopback"])

    def test_publico(self):
        result = mod.ip_private_reserved_check("8.8.8.8")
        self.assertTrue(result["is_global"])
        self.assertFalse(result["is_private"])

    def test_documentacao(self):
        self.assertTrue(mod.ip_private_reserved_check("192.0.2.1")["is_documentation"])

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_private_reserved_check("não-é-ip")


class IpBogonTests(unittest.TestCase):
    def test_bogon_privado(self):
        result = mod.ip_bogon_check("10.0.0.1")
        self.assertTrue(result["is_bogon"])
        self.assertIn("privado", result["reasons"])

    def test_bogon_cgnat(self):
        result = mod.ip_bogon_check("100.64.1.2")
        self.assertTrue(result["is_bogon"])
        self.assertTrue(any("CGNAT" in reason for reason in result["reasons"]))

    def test_bogon_benchmark(self):
        self.assertTrue(mod.ip_bogon_check("198.18.0.1")["is_bogon"])

    def test_nao_bogon(self):
        result = mod.ip_bogon_check("8.8.8.8")
        self.assertFalse(result["is_bogon"])
        self.assertEqual(result["reasons"], [])

    def test_bogon_ipv6_documentacao(self):
        self.assertTrue(mod.ip_bogon_check("2001:db8::1")["is_bogon"])

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_bogon_check("x")


class IpPrefixOriginTests(unittest.TestCase):
    def test_origem(self):
        result = mod.ip_prefix_origin("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["prefix"], "8.8.8.0/24")
        self.assertTrue(result["announced"])
        self.assertEqual(result["asns"][0]["asn"], 15169)
        self.assertEqual(result["asns"][0]["holder"], "Google LLC")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_prefix_origin("invalido", fetcher=_full_fake())

    def test_fonte_erro(self):
        with self.assertRaises(Exception):
            mod.ip_prefix_origin(
                "8.8.8.8",
                fetcher=_fake_fetcher_factory({"network-info": _response({}, status=500)}),
            )


class IpAsnLookupTests(unittest.TestCase):
    def test_lookup(self):
        result = mod.ip_asn_lookup("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["asn_name"], "Google LLC")
        self.assertEqual(result["prefix"], "8.8.8.0/24")
        self.assertEqual(result["country"], "US")

    def test_sem_asn(self):
        fake = _fake_fetcher_factory(
            {
                "network-info": {"data": {"prefix": "8.8.8.0/24", "asns": []}},
                "geolocation": {"data": {"located_resources": []}},
            }
        )
        result = mod.ip_asn_lookup("8.8.8.8", fetcher=fake)
        self.assertIsNone(result["asn"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_asn_lookup("x", fetcher=_full_fake())


class IpAsnHistoryTests(unittest.TestCase):
    def test_historico_ordenado(self):
        result = mod.ip_asn_history("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["asn_count"], 2)
        self.assertEqual(result["history"][0]["asn"], 36040)
        self.assertEqual(result["history"][1]["asn"], 15169)

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_asn_history("x", fetcher=_full_fake())


class IpPrefixAnnounceHistoryTests(unittest.TestCase):
    def test_historico(self):
        result = mod.ip_prefix_announce_history("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(len(result["announcements"]), 1)
        self.assertEqual(result["announcements"][0]["prefix"], "8.8.8.0/24")
        self.assertEqual(result["announcements"][0]["first_seen"], "2010-01-01T00:00:00")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_prefix_announce_history("x", fetcher=_full_fake())


class IpGeolocationSourcesTests(unittest.TestCase):
    def test_duas_fontes(self):
        result = mod.ip_geolocation_sources("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(len(result["sources"]), 2)
        self.assertEqual(result["sources"][0]["source"], "ip-api")
        self.assertEqual(result["sources"][1]["source"], "ripestat")
        self.assertEqual(result["sources"][0]["city"], "Mountain View")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_geolocation_sources("x", fetcher=_full_fake())


class IpGeolocationDisagreementTests(unittest.TestCase):
    def test_acordo(self):
        result = mod.ip_geolocation_disagreement("8.8.8.8", fetcher=_full_fake())
        self.assertTrue(result["country_agreement"])
        self.assertTrue(result["city_agreement"])
        self.assertEqual(result["max_distance_km"], 0.0)
        self.assertEqual(result["disagreement"], "acordo")

    def test_divergencia_alta(self):
        fake = _fake_fetcher_factory(
            {
                "ip-api.com": {
                    "status": "success", "country": "United States", "countryCode": "US",
                    "city": "Mountain View", "lat": 37.4, "lon": -122.08,
                },
                "geolocation": {
                    "data": {
                        "located_resources": [
                            {
                                "locations": [
                                    {
                                        "country": "DE", "city": "Berlin",
                                        "latitude": 52.52, "longitude": 13.40,
                                    }
                                ]
                            }
                        ]
                    }
                },
            }
        )
        result = mod.ip_geolocation_disagreement("8.8.8.8", fetcher=fake)
        self.assertFalse(result["country_agreement"])
        self.assertEqual(result["disagreement"], "divergência alta")
        self.assertGreater(result["max_distance_km"], 8000)

    def test_fonte_unica(self):
        fake = _fake_fetcher_factory({"ip-api.com": _IP_API})
        result = mod.ip_geolocation_disagreement("8.8.8.8", fetcher=fake)
        self.assertEqual(result["disagreement"], "fonte única")


class IpGeolocationPrecisionTests(unittest.TestCase):
    def test_precisao_alta(self):
        result = mod.ip_geolocation_precision("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["confidence"], "alta")
        self.assertAlmostEqual(result["lat"], 37.4)
        self.assertEqual(result["sources_used"], 2)

    def test_sem_fontes(self):
        result = mod.ip_geolocation_precision("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["lat"])
        self.assertEqual(result["confidence"], "desconhecida")

    def test_fonte_unica_raio_estimado(self):
        fake = _fake_fetcher_factory({"ip-api.com": _IP_API})
        result = mod.ip_geolocation_precision("8.8.8.8", fetcher=fake)
        self.assertTrue(result["radius_estimated"])
        self.assertEqual(result["radius_km"], 100.0)


class IpTimezoneDeriveTests(unittest.TestCase):
    def test_timezone_ip_api(self):
        result = mod.ip_timezone_derive("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["timezone"], "America/Los_Angeles")
        self.assertEqual(result["source"], "ip-api")

    def test_estimado_por_longitude(self):
        fake = _fake_fetcher_factory(
            {
                "ip-api.com": {
                    "status": "success", "country": "Brazil", "countryCode": "BR",
                    "city": "São Paulo", "lat": -23.5, "lon": -46.6,
                }
            }
        )
        result = mod.ip_timezone_derive("8.8.8.8", fetcher=fake)
        self.assertEqual(result["timezone"], "UTC-03:00")
        self.assertEqual(result["utc_offset_hours"], -3)

    def test_sem_geo(self):
        result = mod.ip_timezone_derive("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["timezone"])


class IpCountryConsistencyTests(unittest.TestCase):
    def test_consistente(self):
        result = mod.ip_country_consistency("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["rdap_country"], "US")
        self.assertEqual(result["geo_country"], "US")
        self.assertTrue(result["consistent"])

    def test_inconsistente(self):
        fake = _fake_fetcher_factory(
            {
                "rdap.arin.net": {**_RDAP, "country": "NL"},
                "ip-api.com": _IP_API,
                "geolocation": _RIPE_GEOLOCATION,
            }
        )
        result = mod.ip_country_consistency("8.8.8.8", fetcher=fake)
        self.assertFalse(result["consistent"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_country_consistency("x", fetcher=_full_fake())


class IpPtrHostnameTests(unittest.TestCase):
    def test_ptr(self):
        result = mod.ip_ptr_hostname_extract("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["hostname"], "dns.google")
        self.assertTrue(result["has_ptr"])

    def test_sem_ptr(self):
        fake = _fake_fetcher_factory({"dns.google": {"Answer": []}})
        result = mod.ip_ptr_hostname_extract("8.8.8.8", fetcher=fake)
        self.assertIsNone(result["hostname"])
        self.assertFalse(result["has_ptr"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_ptr_hostname_extract("x", fetcher=_full_fake())


class IpHostnamePatternTests(unittest.TestCase):
    def test_nuvem(self):
        result = mod.ip_hostname_pattern_classify("ec2-1-2-3-4.compute.amazonaws.com")
        self.assertEqual(result["category"], "cloud")

    def test_cdn(self):
        result = mod.ip_hostname_pattern_classify("cache-01.cloudflare.com")
        self.assertEqual(result["category"], "cdn")

    def test_isp(self):
        result = mod.ip_hostname_pattern_classify("dynamic-1-2-3-4.pool.telecom.example")
        self.assertEqual(result["category"], "isp")

    def test_generico(self):
        result = mod.ip_hostname_pattern_classify("server01.example.com")
        self.assertEqual(result["category"], "genérico")

    def test_sem_hostname(self):
        self.assertEqual(mod.ip_hostname_pattern_classify("")["category"], "sem hostname")
        self.assertEqual(mod.ip_hostname_pattern_classify(None)["category"], "sem hostname")


class IpReputationAggregateTests(unittest.TestCase):
    def test_score_ponderado(self):
        lists = {
            "blocklist-a": {"entries": {"8.8.8.8"}, "weight": 0.6},
            "blocklist-b": {"entries": {"1.1.1.1"}, "weight": 0.4},
        }
        result = mod.ip_reputation_aggregate("8.8.8.8", lists)
        self.assertEqual(result["score"], 60.0)
        self.assertEqual(result["level"], "média")
        self.assertTrue(result["hits"][0]["matched"])
        self.assertFalse(result["hits"][1]["matched"])

    def test_cidr(self):
        lists = {"rede": {"entries": {"8.8.8.0/24"}, "weight": 1}}
        result = mod.ip_reputation_aggregate("8.8.8.8", lists)
        self.assertEqual(result["score"], 100.0)
        self.assertEqual(result["level"], "alta")

    def test_limpa(self):
        result = mod.ip_reputation_aggregate("8.8.8.8", {"a": {"entries": {"1.1.1.1"}}})
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["level"], "limpa")

    def test_peso_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_reputation_aggregate("8.8.8.8", {"a": {"entries": set(), "weight": 2}})

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_reputation_aggregate("x", {})


class IpAbuseChatterTests(unittest.TestCase):
    def test_urls(self):
        result = mod.ip_abuse_chatter_search("8.8.8.8")
        self.assertIn("8.8.8.8", result["urls"]["abuseipdb"])
        self.assertIn("virustotal.com", result["urls"]["virustotal"])
        self.assertIn("google.com", result["urls"]["google"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_abuse_chatter_search("x")


class IpVpnProxyHintTests(unittest.TestCase):
    def test_asn_vpn(self):
        result = mod.ip_vpn_proxy_hint("1.2.3.4", asn=39351)
        self.assertTrue(result["vpn_proxy_hint"])
        self.assertEqual(result["provider"], "Mullvad")

    def test_hostname_vpn(self):
        result = mod.ip_vpn_proxy_hint("1.2.3.4", asn=15169, hostname="node-1.nordvpn.com")
        self.assertTrue(result["vpn_proxy_hint"])

    def test_sem_indicio(self):
        result = mod.ip_vpn_proxy_hint("8.8.8.8", asn=15169, hostname="dns.google")
        self.assertFalse(result["vpn_proxy_hint"])

    def test_asn_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_vpn_proxy_hint("8.8.8.8", asn="ASx")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_vpn_proxy_hint("x", asn=15169)


class IpHostingProviderTests(unittest.TestCase):
    def test_aws(self):
        result = mod.ip_hosting_provider_identify("1.2.3.4", asn=16509)
        self.assertTrue(result["hosting"])
        self.assertEqual(result["provider"], "Amazon (AWS)")

    def test_hostname(self):
        result = mod.ip_hosting_provider_identify("1.2.3.4", asn=99999, hostname="vm.digitalocean.com")
        self.assertTrue(result["signals"])

    def test_sem_provedor(self):
        result = mod.ip_hosting_provider_identify("1.2.3.4", asn=99999, hostname="home.example.com")
        self.assertFalse(result["hosting"])

    def test_asn_via_ripestat(self):
        result = mod.ip_hosting_provider_identify("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["provider"], "Google (GCP)")


class IpCdnIdentifyTests(unittest.TestCase):
    def test_cloudflare(self):
        result = mod.ip_cdn_identify("1.2.3.4", asn=13335)
        self.assertTrue(result["is_cdn"])
        self.assertEqual(result["cdn"], "Cloudflare")

    def test_hostname(self):
        result = mod.ip_cdn_identify("1.2.3.4", asn=99999, hostname="edge.fastly.net")
        self.assertTrue(result["signals"])

    def test_sem_cdn(self):
        result = mod.ip_cdn_identify("1.2.3.4", asn=99999)
        self.assertFalse(result["is_cdn"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_cdn_identify("x", asn=13335)


class IpAnycastDetectTests(unittest.TestCase):
    def test_sem_anycast(self):
        result = mod.ip_anycast_detect("8.8.8.8", fetcher=_full_fake())
        self.assertFalse(result["anycast_hint"])
        self.assertEqual(result["max_distance_km"], 0.0)

    def test_anycast(self):
        fake = _fake_fetcher_factory(
            {
                "ip-api.com": {
                    "status": "success", "country": "United States", "countryCode": "US",
                    "city": "Mountain View", "lat": 37.4, "lon": -122.08,
                },
                "geolocation": {
                    "data": {
                        "located_resources": [
                            {
                                "locations": [
                                    {
                                        "country": "AU", "city": "Sydney",
                                        "latitude": -33.86, "longitude": 151.20,
                                    }
                                ]
                            }
                        ]
                    }
                },
            }
        )
        result = mod.ip_anycast_detect("8.8.8.8", fetcher=fake)
        self.assertTrue(result["anycast_hint"])
        self.assertGreater(result["max_distance_km"], 5000)

    def test_fonte_unica(self):
        result = mod.ip_anycast_detect("8.8.8.8", fetcher=_fake_fetcher_factory({"ip-api.com": _IP_API}))
        self.assertFalse(result["anycast_hint"])


class IpSharedHostingScoreTests(unittest.TestCase):
    def test_dedicado(self):
        result = mod.ip_shared_hosting_score("8.8.8.8", ["example.com"])
        self.assertEqual(result["domain_count"], 1)
        self.assertEqual(result["classification"], "provavelmente dedicado")

    def test_compartilhado(self):
        domains = [f"site{i}.example" for i in range(50)]
        result = mod.ip_shared_hosting_score("8.8.8.8", domains)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["classification"], "compartilhado")

    def test_sem_dominios(self):
        result = mod.ip_shared_hosting_score("8.8.8.8", [])
        self.assertEqual(result["domain_count"], 0)
        self.assertEqual(result["score"], 0)

    def test_dedup_e_limpeza(self):
        result = mod.ip_shared_hosting_score("8.8.8.8", ["Example.COM ", "example.com", ""])
        self.assertEqual(result["domain_count"], 1)

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_shared_hosting_score("x", [])


class IpDedicatedCheckTests(unittest.TestCase):
    def test_dedicado(self):
        result = mod.ip_dedicated_check("8.8.8.8", ["example.com"])
        self.assertTrue(result["dedicated_hint"])

    def test_compartilhado(self):
        result = mod.ip_dedicated_check("8.8.8.8", ["a.com", "b.com", "c.com"])
        self.assertFalse(result["dedicated_hint"])
        self.assertEqual(result["domain_count"], 3)

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_dedicated_check("x", [])


class IpPrefixSizeClassifyTests(unittest.TestCase):
    def test_slash24(self):
        result = mod.ip_prefix_size_classify("8.8.8.8", prefix="8.8.8.0/24")
        self.assertEqual(result["size_class"], "pequeno (/24)")
        self.assertEqual(result["addresses"], 256)

    def test_host(self):
        result = mod.ip_prefix_size_classify("8.8.8.8", prefix="8.8.8.8/32")
        self.assertEqual(result["size_class"], "host")
        self.assertEqual(result["addresses"], 1)

    def test_via_ripestat(self):
        result = mod.ip_prefix_size_classify("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["prefix"], "8.8.8.0/24")

    def test_ip_fora_do_prefixo(self):
        with self.assertRaises(ValidationError):
            mod.ip_prefix_size_classify("8.8.8.8", prefix="10.0.0.0/8")

    def test_ipv6(self):
        result = mod.ip_prefix_size_classify("2001:db8::1", prefix="2001:db8::/48")
        self.assertEqual(result["size_class"], "pequeno (/48)")


class IpPrefixNeighborsTests(unittest.TestCase):
    def test_vizinhos(self):
        result = mod.ip_prefix_neighbors("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["neighbors"], ["8.8.4.0/24"])
        self.assertEqual(result["total_prefixes"], 2)

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_prefix_neighbors("x", fetcher=_full_fake())


class IpRoutePathSummaryTests(unittest.TestCase):
    def test_caminho(self):
        result = mod.ip_route_path_summary("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["path"], [3356, 15169])
        self.assertEqual(result["path_length"], 2)
        self.assertEqual(result["origin_asn"], 15169)
        self.assertEqual(result["peer_asn"], 3356)
        self.assertEqual(result["prefix"], "8.8.8.0/24")

    def test_sem_caminho(self):
        result = mod.ip_route_path_summary("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertEqual(result["path"], [])
        self.assertIsNone(result["origin_asn"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_route_path_summary("x", fetcher=_full_fake())


class IpWhoisRirTests(unittest.TestCase):
    def test_rir(self):
        result = mod.ip_whois_rir_identify("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["rir"], "ARIN")
        self.assertEqual(result["port43"], "whois.arin.net")
        self.assertEqual(result["handle"], "NET-8-8-8-0-1")

    def test_rir_por_link(self):
        fake = _fake_fetcher_factory(
            {"rdap.arin.net": {"links": [{"href": "https://rdap.db.ripe.net/ip/1.2.3.4"}]}}
        )
        result = mod.ip_whois_rir_identify("1.2.3.4", fetcher=fake)
        self.assertEqual(result["rir"], "RIPE NCC")

    def test_sem_rir(self):
        result = mod.ip_whois_rir_identify("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["rir"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_whois_rir_identify("x", fetcher=_full_fake())


class IpAllocationTypeTests(unittest.TestCase):
    def test_tipo(self):
        result = mod.ip_allocation_type("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["allocation_type"], "direct_allocation")
        self.assertEqual(result["allocation_type_raw"], "DIRECT ALLOCATION")
        self.assertEqual(result["status"], ["active"])
        self.assertEqual(result["start_address"], "8.8.8.0")

    def test_sem_tipo(self):
        result = mod.ip_allocation_type("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["allocation_type"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_allocation_type("x", fetcher=_full_fake())


class IpRegistrationDateTests(unittest.TestCase):
    def test_data(self):
        result = mod.ip_registration_date("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["registration_date"], "2014-03-14T00:00:00Z")
        self.assertEqual(result["last_changed"], "2020-01-01T00:00:00Z")

    def test_sem_eventos(self):
        result = mod.ip_registration_date("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["registration_date"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_registration_date("x", fetcher=_full_fake())


class IpOrgHolderTests(unittest.TestCase):
    def test_titular(self):
        result = mod.ip_org_holder("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["organization"], "Google LLC")
        self.assertEqual(result["handle"], "GOGL")

    def test_sem_entidades(self):
        result = mod.ip_org_holder("8.8.8.8", fetcher=_fake_fetcher_factory({}))
        self.assertIsNone(result["organization"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_org_holder("x", fetcher=_full_fake())


class IpContactAbuseTests(unittest.TestCase):
    def test_contato(self):
        result = mod.ip_contact_abuse("8.8.8.8", fetcher=_full_fake())
        self.assertEqual(result["abuse_contact"], "abuse@google.com")
        self.assertEqual(result["handle"], "ABUSE")

    def test_sem_abuse(self):
        fake = _fake_fetcher_factory(
            {"rdap.arin.net": {"entities": [{"roles": ["registrant"], "vCardArray": ["vcard", []]}]}}
        )
        result = mod.ip_contact_abuse("8.8.8.8", fetcher=fake)
        self.assertIsNone(result["abuse_contact"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_contact_abuse("x", fetcher=_full_fake())


class IpGeolocationHistoryTests(unittest.TestCase):
    def test_mudancas(self):
        observations = [
            {"date": "2024-06-01", "country": "United States", "city": "New York", "lat": 40.7, "lon": -74.0},
            {"date": "2024-01-01", "country": "United States", "city": "Mountain View", "lat": 37.4, "lon": -122.08},
            {"date": "2025-01-01", "country": "Germany", "city": "Berlin", "lat": 52.5, "lon": 13.4},
        ]
        result = mod.ip_geolocation_history("8.8.8.8", observations)
        self.assertEqual(result["observation_count"], 3)
        self.assertEqual(result["observations"][0]["date"], "2024-01-01")
        self.assertEqual(result["change_count"], 2)
        self.assertEqual(result["countries"], ["Germany", "United States"])

    def test_sem_mudanca(self):
        observations = [
            {"date": "2024-01-01", "country": "US", "city": "NYC"},
            {"date": "2024-02-01", "country": "US", "city": "NYC"},
        ]
        result = mod.ip_geolocation_history("8.8.8.8", observations)
        self.assertEqual(result["change_count"], 0)

    def test_sem_data(self):
        with self.assertRaises(ValidationError):
            mod.ip_geolocation_history("8.8.8.8", [{"country": "US"}])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.ip_geolocation_history("x", [])


class TlsVersionProfileTests(unittest.TestCase):
    def test_perfil(self):
        result = mod.tls_version_profile(["TLS 1.2", "TLS 1.3", "TLS 1.2", "0x0303"])
        self.assertEqual(result["versions"], {"TLS 1.2": 3, "TLS 1.3": 1})
        self.assertEqual(result["most_common"], "TLS 1.2")
        self.assertFalse(result["has_deprecated"])

    def test_obsoleto(self):
        result = mod.tls_version_profile(["TLS 1.0", "SSL 3.0", "TLS 1.2"])
        self.assertTrue(result["has_deprecated"])
        self.assertIn("TLS 1.0", result["deprecated_versions"])
        self.assertIn("SSL 3.0", result["deprecated_versions"])

    def test_dicts_e_inteiros(self):
        result = mod.tls_version_profile([{"version": 771}, {"version": "TLS 1.3"}])
        self.assertEqual(result["versions"]["TLS 1.2"], 1)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_version_profile("TLS 1.2")


class TlsCipherProfileTests(unittest.TestCase):
    def test_perfil(self):
        result = mod.tls_cipher_profile(
            ["TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_RC4_128_MD5"]
        )
        self.assertEqual(result["most_common"], "TLS_AES_128_GCM_SHA256")
        self.assertTrue(result["has_weak"])
        self.assertIn("TLS_RSA_WITH_RC4_128_MD5", result["weak_ciphers"])

    def test_sem_fracas(self):
        result = mod.tls_cipher_profile(["TLS_AES_256_GCM_SHA384"])
        self.assertFalse(result["has_weak"])

    def test_dicts(self):
        result = mod.tls_cipher_profile([{"cipher": "TLS_AES_128_GCM_SHA256"}])
        self.assertEqual(result["observations"], 1)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_cipher_profile("TLS_AES_128_GCM_SHA256")


class TlsJa3Tests(unittest.TestCase):
    def test_ja3(self):
        result = mod.tls_ja3_fingerprint(
            {
                "version": 771,
                "ciphers": [4865, 4866, 4867],
                "extensions": [0, 11, 10, 35],
                "curves": [29, 23, 24],
                "point_formats": [0],
            }
        )
        self.assertEqual(result["ja3_string"], "771,4865-4866-4867,0-11-10-35,29-23-24,0")
        self.assertEqual(
            result["ja3"],
            hashlib.md5(b"771,4865-4866-4867,0-11-10-35,29-23-24,0").hexdigest(),
        )

    def test_ja3_grease_removido(self):
        result = mod.tls_ja3_fingerprint(
            {
                "version": "TLS 1.2",
                "ciphers": [0x0A0A, 4865],
                "extensions": [0],
                "curves": [],
                "point_formats": [],
            }
        )
        self.assertEqual(result["ja3_string"], "771,4865,0,,")

    def test_sem_versao(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja3_fingerprint({"ciphers": [4865]})

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja3_fingerprint("não-é-dict")


class TlsJa3sTests(unittest.TestCase):
    def test_ja3s(self):
        result = mod.tls_ja3s_fingerprint(
            {"version": 771, "cipher": 4865, "extensions": [11, 10]}
        )
        self.assertEqual(result["ja3s_string"], "771,4865,11-10")
        self.assertEqual(result["ja3s"], hashlib.md5(b"771,4865,11-10").hexdigest())

    def test_sem_cifra(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja3s_fingerprint({"version": 771, "extensions": []})

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja3s_fingerprint([])


class TlsJa4Tests(unittest.TestCase):
    def test_ja4(self):
        result = mod.tls_ja4_fingerprint(
            {
                "version": "TLS 1.3",
                "sni": "example.com",
                "ciphers": [0x1301, 0x1302, 0x1303],
                "alpn": ["h2"],
                "extensions": [0, 11, 10, 35, 16, 23],
                "signature_algorithms": [1027, 1283],
            }
        )
        cipher_hash = hashlib.sha256(b"1301,1302,1303").hexdigest()[:12]
        ext_hash = hashlib.sha256(b"0000,000a,000b,0010,0017,0023,0403,0503").hexdigest()[:12]
        self.assertEqual(result["ja4"], f"t13d03h206_{cipher_hash}_{ext_hash}")
        self.assertEqual(result["cipher_count"], 3)

    def test_ja4_sem_sni(self):
        result = mod.tls_ja4_fingerprint(
            {"version": "TLS 1.2", "ciphers": [0xC02F], "extensions": [11]}
        )
        self.assertTrue(result["ja4"].startswith("t12n01"))
        self.assertIsNone(result["alpn"])

    def test_ja4_sni_ip(self):
        result = mod.tls_ja4_fingerprint(
            {"version": "TLS 1.2", "sni": "8.8.8.8", "ciphers": [0xC02F], "extensions": []}
        )
        self.assertTrue(result["ja4"].startswith("t12i01"))

    def test_ja4_sem_cifras(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja4_fingerprint({"version": "TLS 1.3", "ciphers": []})

    def test_ja4_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_ja4_fingerprint("x")


class TlsFingerprintMatchTests(unittest.TestCase):
    def test_cobalt_strike(self):
        result = mod.tls_fingerprint_match("72a589da586844d7f0818ce684948eea")
        self.assertTrue(result["matched"])
        self.assertEqual(result["tool"], "Cobalt Strike")
        self.assertEqual(result["severity"], "alta")

    def test_sem_match(self):
        result = mod.tls_fingerprint_match("00000000000000000000000000000000")
        self.assertFalse(result["matched"])
        self.assertIsNone(result["tool"])

    def test_base_do_operador(self):
        result = mod.tls_fingerprint_match(
            "abc123",
            database={"abc123": {"tool": "Ferramenta X", "kind": "C2", "severity": "média"}},
        )
        self.assertTrue(result["matched"])
        self.assertEqual(result["tool"], "Ferramenta X")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.tls_fingerprint_match("")

    def test_base_invalida(self):
        with self.assertRaises(ValidationError):
            mod.tls_fingerprint_match("abc", database="não-é-dict")


class TlsCertTlsMatchTests(unittest.TestCase):
    def test_coerente(self):
        result = mod.tls_cert_tls_match(
            {"sans": ["example.com", "www.example.com"]},
            {"sni": "www.example.com"},
        )
        self.assertTrue(result["coherent"])

    def test_wildcard(self):
        result = mod.tls_cert_tls_match(
            {"sans": ["*.example.com"]},
            {"sni": "api.example.com"},
        )
        self.assertTrue(result["coherent"])

    def test_incoerente(self):
        result = mod.tls_cert_tls_match(
            {"sans": ["example.com"]},
            {"sni": "outro.com"},
        )
        self.assertFalse(result["coherent"])

    def test_sem_sni(self):
        result = mod.tls_cert_tls_match({"sans": ["example.com"]}, {})
        self.assertFalse(result["coherent"])
        self.assertEqual(result["reason"], "handshake sem SNI")

    def test_cert_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_cert_tls_match("x", {"sni": "example.com"})


class TlsSniExtractTests(unittest.TestCase):
    def test_direto(self):
        result = mod.tls_sni_extract({"sni": "example.com"})
        self.assertEqual(result["sni"], "example.com")
        self.assertEqual(result["source"], "sni")

    def test_por_extensao(self):
        result = mod.tls_sni_extract(
            {"extensions": [{"type": 0, "value": "example.com"}]}
        )
        self.assertEqual(result["sni"], "example.com")
        self.assertEqual(result["source"], "extension")

    def test_ausente(self):
        result = mod.tls_sni_extract({"extensions": []})
        self.assertIsNone(result["sni"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_sni_extract("x")


class TlsAlpnProfileTests(unittest.TestCase):
    def test_alpn(self):
        result = mod.tls_alpn_profile({"alpn": ["h2", "http/1.1"]})
        self.assertEqual(result["negotiated"], "h2")
        self.assertTrue(result["has_http2"])
        self.assertEqual(result["descriptions"][0], "HTTP/2")

    def test_por_extensao(self):
        result = mod.tls_alpn_profile(
            {"extensions": [{"type": 16, "protocols": ["http/1.1"]}]}
        )
        self.assertEqual(result["protocols"], ["http/1.1"])
        self.assertFalse(result["has_http2"])

    def test_ausente(self):
        result = mod.tls_alpn_profile({})
        self.assertIsNone(result["negotiated"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_alpn_profile("x")


class TlsSessionResumptionTests(unittest.TestCase):
    def test_ticket(self):
        result = mod.tls_session_resumption({"session_ticket": "abcd1234"})
        self.assertTrue(result["resumption_hint"])

    def test_extensao_35(self):
        result = mod.tls_session_resumption({"extensions": [35]})
        self.assertTrue(result["resumption_hint"])

    def test_sem_resumption(self):
        result = mod.tls_session_resumption({"session_id": "", "extensions": []})
        self.assertFalse(result["resumption_hint"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_session_resumption("x")


class TlsOcspStaplingTests(unittest.TestCase):
    def test_stapling(self):
        result = mod.tls_ocsp_stapling_check({"ocsp_stapling": True})
        self.assertTrue(result["ocsp_stapling"])

    def test_extensao_5(self):
        result = mod.tls_ocsp_stapling_check({"extensions": [5]})
        self.assertTrue(result["ocsp_stapling"])
        self.assertEqual(result["source"], "extensão status_request (5)")

    def test_ausente(self):
        result = mod.tls_ocsp_stapling_check({"extensions": []})
        self.assertFalse(result["ocsp_stapling"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.tls_ocsp_stapling_check("x")


class TlsHstsPolicyTests(unittest.TestCase):
    def test_forte(self):
        result = mod.tls_hsts_policy_parse("max-age=31536000; includeSubDomains; preload")
        self.assertEqual(result["max_age"], 31536000)
        self.assertTrue(result["include_subdomains"])
        self.assertTrue(result["preload"])
        self.assertEqual(result["strength"], "forte")

    def test_fraca(self):
        result = mod.tls_hsts_policy_parse("max-age=86400")
        self.assertEqual(result["strength"], "fraca")

    def test_desativada(self):
        result = mod.tls_hsts_policy_parse("max-age=0")
        self.assertEqual(result["strength"], "desativada (max-age=0)")

    def test_ausente(self):
        result = mod.tls_hsts_policy_parse("")
        self.assertFalse(result["present"])
        self.assertEqual(result["strength"], "ausente")

    def test_sem_max_age(self):
        result = mod.tls_hsts_policy_parse("includeSubDomains")
        self.assertEqual(result["strength"], "inválida (sem max-age)")


class TlsHstsPreloadTests(unittest.TestCase):
    def test_preloaded(self):
        result = mod.tls_hsts_preload_check("github.com")
        self.assertTrue(result["preloaded"])
        self.assertEqual(result["matched"], "github.com")

    def test_subdominio(self):
        result = mod.tls_hsts_preload_check("api.github.com")
        self.assertTrue(result["preloaded"])
        self.assertEqual(result["matched"], "github.com")

    def test_nao_preloaded(self):
        result = mod.tls_hsts_preload_check("exemplo-desconhecido.invalid")
        self.assertFalse(result["preloaded"])

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.tls_hsts_preload_check("")


class HttpSecurityHeadersAuditTests(unittest.TestCase):
    def test_tudo_ok(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        result = mod.http_security_headers_audit(headers)
        self.assertEqual(result["score"], 96)
        self.assertEqual(result["grade"], "A")
        self.assertEqual(result["missing"], [])

    def test_nada(self):
        result = mod.http_security_headers_audit({})
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["grade"], "F")
        self.assertEqual(len(result["missing"]), 6)

    def test_fraco(self):
        headers = {"X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "nosniff"}
        result = mod.http_security_headers_audit(headers)
        self.assertIn("x-frame-options", result["weak"])
        self.assertNotIn("x-content-type-options", result["weak"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_security_headers_audit("não-é-dict")


class HttpServerHeaderTests(unittest.TestCase):
    def test_nginx(self):
        result = mod.http_server_header_identify({"Server": "nginx/1.24.0"})
        self.assertEqual(result["product"], "nginx")
        self.assertEqual(result["version"], "1.24.0")
        self.assertTrue(result["known"])

    def test_apache(self):
        result = mod.http_server_header_identify({"server": "Apache/2.4.57 (Ubuntu)"})
        self.assertEqual(result["product"], "Apache HTTP Server")

    def test_ausente(self):
        result = mod.http_server_header_identify({})
        self.assertFalse(result["known"])
        self.assertIsNone(result["server"])

    def test_desconhecido(self):
        result = mod.http_server_header_identify({"Server": "ServidorX/9.9"})
        self.assertEqual(result["product"], "desconhecido")
        self.assertEqual(result["version"], "9.9")


class HttpTechStackHintTests(unittest.TestCase):
    def test_php(self):
        result = mod.http_tech_stack_hint(
            {"X-Powered-By": "PHP/8.1.0"}, cookies=["PHPSESSID=abc123; path=/"]
        )
        self.assertIn("PHP (X-Powered-By)", result["hints"])
        self.assertIn("PHP (cookie de sessão)", result["hints"])

    def test_django(self):
        result = mod.http_tech_stack_hint({}, cookies=["csrftoken=xyz; sessionid=abc"])
        self.assertIn("Django (CSRF)", result["hints"])

    def test_vazio(self):
        result = mod.http_tech_stack_hint({})
        self.assertEqual(result["hints"], [])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_tech_stack_hint("x")


class HttpCookieSecurityAuditTests(unittest.TestCase):
    def test_ok(self):
        result = mod.http_cookie_security_audit(
            {"Set-Cookie": ["sess=abc; Secure; HttpOnly; SameSite=Lax"]}
        )
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["issues"], [])
        self.assertEqual(result["secure_count"], 1)

    def test_problemas(self):
        result = mod.http_cookie_security_audit(
            {"Set-Cookie": "sess=abc; path=/"}
        )
        self.assertEqual(len(result["issues"]), 3)
        self.assertEqual(result["secure_count"], 0)

    def test_sem_cookies(self):
        result = mod.http_cookie_security_audit({})
        self.assertEqual(result["total"], 0)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_cookie_security_audit("x")


class HttpStatusProfileTests(unittest.TestCase):
    def test_perfil(self):
        observations = [
            {"path": "/", "status": 200},
            {"path": "/login", "status": 302},
            {"path": "/admin", "status": 403},
            {"path": "/api", "status": 500},
        ]
        result = mod.http_status_profile(observations)
        self.assertEqual(result["by_class"], {"2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1, "outros": 0})
        self.assertEqual(result["error_rate"], 0.5)
        self.assertEqual(len(result["errors"]), 2)

    def test_tuplas(self):
        result = mod.http_status_profile([("/", 200), ("/x", 404)])
        self.assertEqual(result["total"], 2)

    def test_status_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_status_profile([{"path": "/", "status": 999}])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_status_profile("x")


class HttpRobotsTxtParseTests(unittest.TestCase):
    def test_parse(self):
        content = (
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /privado/\n"
            "Allow: /publico/\n"
            "\n"
            "User-agent: Googlebot\n"
            "Disallow: /tmp/\n"
            "\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        result = mod.http_robots_txt_parse(content)
        self.assertEqual(len(result["groups"]), 2)
        self.assertEqual(result["groups"][0]["disallow"], ["/admin/", "/privado/"])
        self.assertEqual(result["groups"][0]["allow"], ["/publico/"])
        self.assertEqual(result["sitemaps"], ["https://example.com/sitemap.xml"])
        self.assertEqual(result["disallow_total"], 3)

    def test_vazio(self):
        result = mod.http_robots_txt_parse("")
        self.assertEqual(result["groups"], [])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_robots_txt_parse(123)


class HttpSitemapParseTests(unittest.TestCase):
    def test_urlset(self):
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/</loc>"
            "<lastmod>2024-01-01</lastmod><changefreq>daily</changefreq>"
            "<priority>1.0</priority></url>"
            "<url><loc>https://example.com/sobre</loc></url>"
            "</urlset>"
        )
        result = mod.http_sitemap_parse(content)
        self.assertEqual(result["type"], "urlset")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["urls"][0]["loc"], "https://example.com/")
        self.assertEqual(result["urls"][0]["priority"], 1.0)
        self.assertIsNone(result["urls"][1]["priority"])

    def test_sitemapindex(self):
        content = (
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<sitemap><loc>https://example.com/s1.xml</loc>"
            "<lastmod>2024-01-01</lastmod></sitemap>"
            "</sitemapindex>"
        )
        result = mod.http_sitemap_parse(content)
        self.assertEqual(result["type"], "sitemapindex")
        self.assertEqual(result["count"], 1)

    def test_xml_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_sitemap_parse("<urlset><url>")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.http_sitemap_parse("")


class HttpSecurityTxtParseTests(unittest.TestCase):
    def test_parse(self):
        content = (
            "Contact: mailto:security@example.com\n"
            "Contact: https://example.com/security\n"
            "Expires: 2026-12-31T00:00:00.000Z\n"
            "Policy: https://example.com/policy\n"
            "Preferred-Languages: pt, en\n"
        )
        result = mod.http_security_txt_parse(content)
        self.assertEqual(len(result["contacts"]), 2)
        self.assertTrue(result["has_contact"])
        self.assertEqual(result["expires"], "2026-12-31T00:00:00.000Z")
        self.assertEqual(result["fields"]["policy"], "https://example.com/policy")

    def test_sem_contato(self):
        result = mod.http_security_txt_parse("Expires: 2026-01-01T00:00:00Z\n")
        self.assertFalse(result["has_contact"])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.http_security_txt_parse(123)


class WebSurfaceInventoryTests(unittest.TestCase):
    def test_inventario(self):
        result = mod.web_surface_inventory(
            {
                "entries": [
                    {"host": "example.com", "path": "/"},
                    {"host": "example.com", "path": "/login"},
                    {"host": "api.example.com", "path": "/"},
                    {"host": "example.com", "path": "/"},
                ]
            }
        )
        self.assertEqual(result["host_count"], 2)
        self.assertEqual(result["path_count"], 2)
        self.assertEqual(result["top_paths"][0], {"path": "/", "count": 3})

    def test_listas(self):
        result = mod.web_surface_inventory(
            {"hosts": ["a.com", "b.com", "a.com"], "paths": ["/", "/x"]}
        )
        self.assertEqual(result["hosts"], ["a.com", "b.com"])
        self.assertEqual(result["path_count"], 2)

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.web_surface_inventory("x")


class NetworkServiceBannerParseTests(unittest.TestCase):
    def test_ssh(self):
        result = mod.network_service_banner_parse("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3")
        self.assertEqual(result["service"], "SSH")
        self.assertEqual(result["product"], "OpenSSH_8.9p1")
        self.assertEqual(result["version"], "2.0")

    def test_ftp(self):
        result = mod.network_service_banner_parse("220 ProFTPD 1.3.7 Server ready.")
        self.assertEqual(result["service"], "FTP")
        self.assertEqual(result["version"], "1.3.7")

    def test_smtp(self):
        result = mod.network_service_banner_parse("220 mail.example.com ESMTP Postfix")
        self.assertEqual(result["service"], "SMTP")

    def test_imap(self):
        result = mod.network_service_banner_parse("* OK Dovecot ready.")
        self.assertEqual(result["service"], "IMAP")

    def test_desconhecido(self):
        result = mod.network_service_banner_parse("olá, sou um banner qualquer")
        self.assertEqual(result["service"], "desconhecido")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.network_service_banner_parse("")


class NetworkPortProfileTests(unittest.TestCase):
    def test_perfil(self):
        ports = [
            {"port": 80, "state": "open", "service": "http"},
            {"port": 443, "state": "open", "service": "https"},
            {"port": 22, "state": "open", "service": "ssh"},
            {"port": 445, "state": "open", "service": "smb"},
            {"port": 8080, "state": "closed"},
        ]
        result = mod.network_port_profile(ports)
        self.assertEqual(result["open_count"], 4)
        self.assertEqual(result["closed_count"], 1)
        self.assertEqual(len(result["risky_open"]), 1)
        self.assertEqual(result["risky_open"][0]["port"], 445)
        self.assertEqual(result["services"], ["http", "https", "smb", "ssh"])

    def test_inteiros(self):
        result = mod.network_port_profile([80, 443])
        self.assertEqual(result["open_count"], 2)

    def test_porta_invalida(self):
        with self.assertRaises(ValidationError):
            mod.network_port_profile([{"port": 70000, "state": "open"}])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_port_profile("x")


class NetworkBannerFingerprintTests(unittest.TestCase):
    def test_fingerprint(self):
        result = mod.network_banner_fingerprint("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3")
        expected = hashlib.sha256(b"ssh-2.0-openssh_8.9p1 ubuntu-3").hexdigest()
        self.assertEqual(result["fingerprint"], expected)
        self.assertEqual(result["service"], "SSH")

    def test_deterministico(self):
        first = mod.network_banner_fingerprint("220 ProFTPD 1.3.7 Server ready.")
        second = mod.network_banner_fingerprint("220  ProFTPD   1.3.7 Server ready.")
        self.assertEqual(first["fingerprint"], second["fingerprint"])

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.network_banner_fingerprint("")


class NetworkServiceVersionGuessTests(unittest.TestCase):
    def test_ssh_alta(self):
        result = mod.network_service_version_guess("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3")
        self.assertEqual(result["version"], "2.0")
        self.assertEqual(result["confidence"], "alta")

    def test_ftp_media(self):
        result = mod.network_service_version_guess("220 ProFTPD 1.3.7 Server ready.")
        self.assertEqual(result["version"], "1.3.7")
        self.assertEqual(result["confidence"], "média")

    def test_sem_versao(self):
        result = mod.network_service_version_guess("olá banner")
        self.assertIsNone(result["version"])
        self.assertEqual(result["confidence"], "baixa")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            mod.network_service_version_guess("")


class NetworkExposureSummaryTests(unittest.TestCase):
    def test_exposicao(self):
        result = mod.network_exposure_summary(
            {
                "ip": "8.8.8.8",
                "ports": [
                    {"port": 80, "state": "open", "service": "http"},
                    {"port": 445, "state": "open", "service": "smb"},
                    {"port": 3389, "state": "open", "service": "rdp"},
                ],
            }
        )
        self.assertEqual(result["open_ports"], 3)
        self.assertEqual(len(result["risky_services"]), 2)
        self.assertEqual(result["exposure_score"], 56)
        self.assertEqual(result["risk_level"], "alto")

    def test_minimo(self):
        result = mod.network_exposure_summary({"ip": "8.8.8.8", "ports": []})
        self.assertEqual(result["exposure_score"], 0)
        self.assertEqual(result["risk_level"], "mínimo")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_exposure_summary({"ip": "x", "ports": []})

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_exposure_summary("x")


class NetworkPassiveFingerprintTests(unittest.TestCase):
    def test_fingerprint(self):
        result = mod.network_passive_fingerprint(
            {"ttl": 64, "window_size": 5840, "mss": 1460, "tcp_options": ["mss", "sackOK", "nop", "ws"]}
        )
        self.assertEqual(result["fingerprint"], "64:5840:1460:mss,sackOK,nop,ws")

    def test_sem_opcionais(self):
        result = mod.network_passive_fingerprint({"ttl": 128, "window_size": 8192})
        self.assertEqual(result["fingerprint"], "128:8192:*:*")
        self.assertIsNone(result["mss"])

    def test_ttl_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_passive_fingerprint({"ttl": 300, "window_size": 8192})

    def test_janela_invalida(self):
        with self.assertRaises(ValidationError):
            mod.network_passive_fingerprint({"ttl": 64, "window_size": -1})

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_passive_fingerprint("x")


class NetworkOsGuessPassiveTests(unittest.TestCase):
    def test_linux(self):
        result = mod.network_os_guess_passive({"ttl": 64, "window_size": 5840, "mss": 1460})
        self.assertEqual(result["os_guess"], "Linux")
        self.assertEqual(result["confidence"], "alta")

    def test_windows(self):
        result = mod.network_os_guess_passive({"ttl": 128, "window_size": 8192})
        self.assertEqual(result["os_guess"], "Windows")
        self.assertEqual(result["confidence"], "alta")

    def test_conflitante(self):
        result = mod.network_os_guess_passive({"ttl": 64, "window_size": 8192})
        self.assertEqual(result["confidence"], "baixa")

    def test_observacoes_invalidas(self):
        with self.assertRaises(ValidationError):
            mod.network_os_guess_passive({"ttl": 0, "window_size": 8192})


class NetworkTtlOsHintTests(unittest.TestCase):
    def test_linux(self):
        result = mod.network_ttl_os_hint(54)
        self.assertEqual(result["initial_ttl"], 64)
        self.assertEqual(result["hops_estimate"], 10)
        self.assertEqual(result["os_family"], "Linux/Unix/macOS/Android")

    def test_windows(self):
        result = mod.network_ttl_os_hint(120)
        self.assertEqual(result["initial_ttl"], 128)
        self.assertEqual(result["os_family"], "Windows")

    def test_roteador(self):
        result = mod.network_ttl_os_hint(250)
        self.assertEqual(result["initial_ttl"], 255)
        self.assertEqual(result["os_family"], "roteador/Cisco/Solaris")

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            mod.network_ttl_os_hint(0)
        with self.assertRaises(ValidationError):
            mod.network_ttl_os_hint(256)


if __name__ == "__main__":
    unittest.main()
