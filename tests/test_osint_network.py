"""Testes do grupo G5 (IPs e rede) — só fixtures sintéticas em memória.

Nenhum teste faz rede ao vivo: o ``fetcher`` de cada função de rede é
substituído por um fake que devolve ``FetchResult`` construído em memória.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_network as net_mod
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


class CidrContainsTests(unittest.TestCase):
    def test_ipv4_dentro(self):
        self.assertTrue(net_mod.cidr_contains("192.168.0.0/24", "192.168.0.42"))

    def test_ipv4_fora(self):
        self.assertFalse(net_mod.cidr_contains("192.168.0.0/24", "192.168.1.1"))

    def test_ipv6_dentro(self):
        self.assertTrue(net_mod.cidr_contains("2001:db8::/32", "2001:db8::1"))

    def test_limites_do_cidr(self):
        self.assertTrue(net_mod.cidr_contains("10.0.0.0/8", "10.255.255.255"))
        self.assertFalse(net_mod.cidr_contains("10.0.0.0/8", "11.0.0.0"))

    def test_cidr_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_contains("não-é-cidr", "1.2.3.4")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_contains("10.0.0.0/8", "999.1.1.1")

    def test_versoes_diferentes(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_contains("10.0.0.0/8", "2001:db8::1")


class CidrSplitTests(unittest.TestCase):
    def test_divide_em_quatro(self):
        self.assertEqual(
            net_mod.cidr_split("192.168.0.0/24", 26),
            ["192.168.0.0/26", "192.168.0.64/26", "192.168.0.128/26", "192.168.0.192/26"],
        )

    def test_ipv6(self):
        self.assertEqual(
            net_mod.cidr_split("2001:db8::/126", 127),
            ["2001:db8::/127", "2001:db8::2/127"],
        )

    def test_novo_prefixo_menor_ou_igual(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_split("192.168.0.0/24", 24)
        with self.assertRaises(ValidationError):
            net_mod.cidr_split("192.168.0.0/24", 16)

    def test_novo_prefixo_acima_do_maximo(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_split("192.168.0.0/24", 33)

    def test_muitas_subredes(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_split("10.0.0.0/8", 30)


class CidrSummarizeTests(unittest.TestCase):
    def test_resume_bloco_contiguo(self):
        self.assertEqual(
            net_mod.cidr_summarize(["192.168.0.0", "192.168.0.1", "192.168.0.2", "192.168.0.3"]),
            ["192.168.0.0/30"],
        )

    def test_ips_esparsos(self):
        self.assertEqual(
            net_mod.cidr_summarize(["10.0.0.1", "10.0.0.2"]),
            ["10.0.0.1/32", "10.0.0.2/32"],
        )

    def test_mistura_v4_v6(self):
        self.assertEqual(
            net_mod.cidr_summarize(["10.0.0.1", "2001:db8::1"]),
            ["10.0.0.1/32", "2001:db8::1/128"],
        )

    def test_lista_vazia(self):
        self.assertEqual(net_mod.cidr_summarize([]), [])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.cidr_summarize(["10.0.0.1", "lixo"])


class BgpTests(unittest.TestCase):
    def test_prefix_info(self):
        fetcher = _fake_fetcher_factory(
            {
                "prefix-overview": {
                    "data": {
                        "resource": "8.8.8.0/24",
                        "announced": True,
                        "asns": [{"asn": 15169, "holder": "Google LLC"}],
                    }
                }
            }
        )
        result = net_mod.bgp_prefix_info("8.8.8.0/24", fetcher=fetcher)
        self.assertEqual(result["prefix"], "8.8.8.0/24")
        self.assertTrue(result["announced"])
        self.assertEqual(result["asns"], [{"asn": 15169, "holder": "Google LLC"}])

    def test_prefix_info_nao_anunciado(self):
        fetcher = _fake_fetcher_factory({"prefix-overview": {"data": {"resource": "10.0.0.0/8", "announced": False, "asns": []}}})
        result = net_mod.bgp_prefix_info("10.0.0.0/8", fetcher=fetcher)
        self.assertFalse(result["announced"])
        self.assertEqual(result["asns"], [])

    def test_prefix_info_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.bgp_prefix_info("lixo", fetcher=_fake_fetcher_factory({}))

    def test_visibility(self):
        fetcher = _fake_fetcher_factory(
            {
                "prefix-visibility": {
                    "data": {"resource": "8.8.8.0/24", "visibility": 0.97, "peers_seen": 120, "peers_total": 124}
                }
            }
        )
        result = net_mod.bgp_visibility("8.8.8.0/24", fetcher=fetcher)
        self.assertEqual(result["visibility"], 0.97)
        self.assertEqual(result["peers_seen"], 120)
        self.assertEqual(result["peers_total"], 124)

    def test_visibility_sem_dados(self):
        fetcher = _fake_fetcher_factory({"prefix-visibility": {"data": {}}})
        result = net_mod.bgp_visibility("8.8.8.0/24", fetcher=fetcher)
        self.assertIsNone(result["visibility"])
        self.assertEqual(result["peers_seen"], 0)

    def test_asn_neighbours(self):
        fetcher = _fake_fetcher_factory(
            {
                "asn-neighbours": {
                    "data": {
                        "neighbours": [
                            {"asn": 1299, "type": "left", "name": "Telia", "power": 120},
                            {"asn": 3356, "type": "peer", "name": "Level3", "power": 90},
                            {"asn": 64500, "type": "right", "name": "Cliente", "power": 5},
                        ]
                    }
                }
            }
        )
        result = net_mod.asn_neighbours("AS15169", fetcher=fetcher)
        self.assertEqual(result["asn"], 15169)
        self.assertEqual([n["asn"] for n in result["upstreams"]], [1299])
        self.assertEqual([n["asn"] for n in result["peers"]], [3356])
        self.assertEqual([n["asn"] for n in result["downstreams"]], [64500])

    def test_asn_neighbours_numero(self):
        fetcher = _fake_fetcher_factory({"asn-neighbours": {"data": {"neighbours": []}}})
        result = net_mod.asn_neighbours(15169, fetcher=fetcher)
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["upstreams"], [])

    def test_asn_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.asn_neighbours("ASXYZ", fetcher=_fake_fetcher_factory({}))


class CloudRangesTests(unittest.TestCase):
    def test_formato_aws(self):
        data = {
            "prefixes": [
                {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"},
                {"ip_prefix": "13.32.0.0/15", "region": "GLOBAL", "service": "CLOUDFRONT"},
            ],
            "ipv6_prefixes": [
                {"ipv6_prefix": "2600:1f18::/32", "region": "us-east-1", "service": "AMAZON"}
            ],
        }
        ranges = net_mod.load_cloud_ranges(data)
        self.assertEqual(len(ranges), 3)
        self.assertEqual(ranges[0], {"prefix": "3.5.140.0/22", "service": "AMAZON", "region": "ap-northeast-2"})
        self.assertEqual(ranges[2]["prefix"], "2600:1f18::/32")

    def test_formato_gcp(self):
        data = {"prefixes": [{"ipv4Prefix": "34.0.0.0/15", "service": "Google Cloud", "scope": "us-central1"}]}
        ranges = net_mod.load_cloud_ranges(data)
        self.assertEqual(ranges, [{"prefix": "34.0.0.0/15", "service": "Google Cloud", "region": "us-central1"}])

    def test_formato_azure(self):
        data = {
            "values": [
                {
                    "properties": {
                        "region": "brazilsouth",
                        "systemService": "AzureCloud",
                        "addressPrefixes": ["20.0.0.0/16", "2001:db8:1::/48"],
                    }
                }
            ]
        }
        ranges = net_mod.load_cloud_ranges(data)
        self.assertEqual(len(ranges), 2)
        self.assertEqual(ranges[0]["service"], "AzureCloud")
        self.assertEqual(ranges[0]["region"], "brazilsouth")

    def test_prefixo_invalido_e_ignorado(self):
        ranges = net_mod.load_cloud_ranges({"prefixes": [{"ip_prefix": "lixo", "service": "X", "region": "Y"}]})
        self.assertEqual(ranges, [])

    def test_dados_invalidos(self):
        with self.assertRaises(ValidationError):
            net_mod.load_cloud_ranges(["não", "é", "dict"])

    def test_match_mais_especifico(self):
        ranges = [
            {"prefix": "13.0.0.0/8", "service": "AMAZON", "region": "GLOBAL"},
            {"prefix": "13.32.0.0/15", "service": "CLOUDFRONT", "region": "GLOBAL"},
        ]
        result = net_mod.cloud_range_match("13.32.10.5", ranges)
        self.assertEqual(result["prefix"], "13.32.0.0/15")
        self.assertEqual(result["service"], "CLOUDFRONT")
        self.assertTrue(result["matched"])

    def test_match_sem_resultado(self):
        ranges = [{"prefix": "13.32.0.0/15", "service": "CLOUDFRONT", "region": "GLOBAL"}]
        self.assertIsNone(net_mod.cloud_range_match("8.8.8.8", ranges))

    def test_match_ipv6(self):
        ranges = [{"prefix": "2600:1f18::/32", "service": "AMAZON", "region": "us-east-1"}]
        result = net_mod.cloud_range_match("2600:1f18::1", ranges)
        self.assertEqual(result["region"], "us-east-1")

    def test_match_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.cloud_range_match("lixo", [])


class GeolocationTests(unittest.TestCase):
    def test_consenso_total(self):
        fetcher = _fake_fetcher_factory(
            {
                "ip-api.com": {
                    "status": "success",
                    "country": "Brazil",
                    "countryCode": "BR",
                    "city": "São Paulo",
                    "lat": -23.55,
                    "lon": -46.63,
                },
                "geolocation": {
                    "data": {
                        "located_resources": [
                            {
                                "locations": [
                                    {"country": "Brazil", "city": "São Paulo", "latitude": -23.55, "longitude": -46.63}
                                ]
                            }
                        ]
                    }
                },
            }
        )
        result = net_mod.ip_geolocation_consensus("8.8.8.8", fetcher=fetcher)
        self.assertEqual(result["country"], "Brazil")
        self.assertEqual(result["city"], "São Paulo")
        self.assertEqual(result["agreement"], "full")
        self.assertEqual(len(result["sources"]), 2)

    def test_consenso_parcial(self):
        fetcher = _fake_fetcher_factory(
            {
                "ip-api.com": {"status": "success", "country": "Brazil", "countryCode": "BR", "city": "Rio", "lat": 0, "lon": 0},
                "geolocation": {
                    "data": {"located_resources": [{"locations": [{"country": "Brazil", "city": "São Paulo"}]}]}
                },
            }
        )
        result = net_mod.ip_geolocation_consensus("8.8.8.8", fetcher=fetcher)
        self.assertEqual(result["agreement"], "partial")

    def test_consenso_divergente(self):
        fetcher = _fake_fetcher_factory(
            {
                "ip-api.com": {"status": "success", "country": "Brazil", "countryCode": "BR", "city": "Rio", "lat": 0, "lon": 0},
                "geolocation": {
                    "data": {"located_resources": [{"locations": [{"country": "United States", "city": "Ashburn"}]}]}
                },
            }
        )
        result = net_mod.ip_geolocation_consensus("8.8.8.8", fetcher=fetcher)
        self.assertEqual(result["agreement"], "none")

    def test_uma_fonte_so(self):
        fetcher = _fake_fetcher_factory(
            {
                "ip-api.com": {"status": "success", "country": "Brazil", "countryCode": "BR", "city": "Rio", "lat": 0, "lon": 0},
                "geolocation": {"data": {"located_resources": []}},
            }
        )
        result = net_mod.ip_geolocation_consensus("8.8.8.8", fetcher=fetcher)
        self.assertEqual(result["agreement"], "single-source")

    def test_nenhuma_fonte(self):
        fetcher = _fake_fetcher_factory(
            {
                "ip-api.com": {"status": "fail", "message": "reserved range"},
                "geolocation": {"data": {"located_resources": []}},
            }
        )
        result = net_mod.ip_geolocation_consensus("127.0.0.1", fetcher=fetcher)
        self.assertIsNone(result["country"])
        self.assertEqual(result["agreement"], "none")
        self.assertEqual(result["sources"], [])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.ip_geolocation_consensus("lixo", fetcher=_fake_fetcher_factory({}))


class DatacenterAsnTests(unittest.TestCase):
    def test_aws(self):
        result = net_mod.datacenter_asn_check("3.5.140.1", "AS16509")
        self.assertTrue(result["datacenter"])
        self.assertEqual(result["asn_name"], "Amazon (AWS)")
        self.assertEqual(result["asn"], 16509)

    def test_azure_numero(self):
        result = net_mod.datacenter_asn_check("20.0.0.1", 8075)
        self.assertTrue(result["datacenter"])
        self.assertEqual(result["asn_name"], "Microsoft (Azure)")

    def test_asn_desconhecido(self):
        result = net_mod.datacenter_asn_check("8.8.8.8", "AS15169")
        self.assertTrue(result["datacenter"])  # Google está na tabela
        result = net_mod.datacenter_asn_check("1.1.1.1", "AS13335")
        self.assertTrue(result["datacenter"])

    def test_asn_fora_da_tabela(self):
        result = net_mod.datacenter_asn_check("8.8.4.4", "AS64500")
        self.assertFalse(result["datacenter"])
        self.assertEqual(result["asn_name"], "")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.datacenter_asn_check("lixo", "AS16509")

    def test_asn_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.datacenter_asn_check("8.8.8.8", "ASXYZ")


class ReverseDnsTests(unittest.TestCase):
    def test_ptr_encontrado(self):
        fetcher = _fake_fetcher_factory(
            {
                "dns.google": {
                    "Answer": [{"name": "8.8.8.8.in-addr.arpa.", "type": 12, "data": "dns.google."}]
                }
            }
        )
        self.assertEqual(net_mod.reverse_dns_bulk(["8.8.8.8"], fetcher=fetcher), {"8.8.8.8": "dns.google"})

    def test_ptr_ausente(self):
        fetcher = _fake_fetcher_factory({"dns.google": {"Status": 3}})
        self.assertEqual(net_mod.reverse_dns_bulk(["192.0.2.1"], fetcher=fetcher), {"192.0.2.1": None})

    def test_ipv6(self):
        seen = {}

        def fake(url: str, **kwargs):
            seen["url"] = url
            return _response({"Answer": [{"type": 12, "data": "exemplo.invalid."}]}, url=url)

        result = net_mod.reverse_dns_bulk(["2001:db8::1"], fetcher=fake)
        self.assertEqual(result, {"2001:db8::1": "exemplo.invalid"})
        self.assertIn("ip6.arpa", seen["url"])

    def test_limite(self):
        with self.assertRaises(ValidationError):
            net_mod.reverse_dns_bulk([f"10.0.0.{i}" for i in range(101)], fetcher=_fake_fetcher_factory({}))

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.reverse_dns_bulk(["lixo"], fetcher=_fake_fetcher_factory({}))

    def test_lista_vazia(self):
        self.assertEqual(net_mod.reverse_dns_bulk([], fetcher=_fake_fetcher_factory({})), {})


class ReputationLocalTests(unittest.TestCase):
    def test_casa_ip_exato(self):
        result = net_mod.ip_reputation_local("1.2.3.4", {"blocklist": {"1.2.3.4", "5.6.7.8"}})
        self.assertEqual(result, [{"list": "blocklist", "matched": True}])

    def test_casa_por_cidr(self):
        result = net_mod.ip_reputation_local("10.1.2.3", {"interna": {"10.0.0.0/8"}})
        self.assertEqual(result, [{"list": "interna", "matched": True}])

    def test_sem_casamento(self):
        result = net_mod.ip_reputation_local(
            "8.8.8.8", {"blocklist": {"1.2.3.4"}, "tor": {"10.0.0.0/8"}}
        )
        self.assertEqual(
            result,
            [{"list": "blocklist", "matched": False}, {"list": "tor", "matched": False}],
        )

    def test_entradas_invalidas_ignoradas(self):
        result = net_mod.ip_reputation_local("8.8.8.8", {"lista": {"lixo", "8.8.8.8"}})
        self.assertEqual(result, [{"list": "lista", "matched": True}])

    def test_listas_invalidas(self):
        with self.assertRaises(ValidationError):
            net_mod.ip_reputation_local("8.8.8.8", ["não", "é", "dict"])

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.ip_reputation_local("lixo", {})


class Ipv6Tests(unittest.TestCase):
    def test_expandir_e_comprimir(self):
        result = net_mod.ipv6_expand_compress("2001:db8::1")
        self.assertEqual(result["expanded"], "2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertEqual(result["compressed"], "2001:db8::1")

    def test_forma_expandida(self):
        result = net_mod.ipv6_expand_compress("2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertEqual(result["compressed"], "2001:db8::1")

    def test_ipv4_rejeitado(self):
        with self.assertRaises(ValidationError):
            net_mod.ipv6_expand_compress("192.168.0.1")

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            net_mod.ipv6_expand_compress("gggg::1")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            net_mod.ipv6_expand_compress("")


if __name__ == "__main__":
    unittest.main()
