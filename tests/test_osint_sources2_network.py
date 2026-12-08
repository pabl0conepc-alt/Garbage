"""Testes dos conectores OSINT de infraestrutura de rede (área 19.13) — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_network.FETCH`` trocado por stub) e as
consultas whois usam um socket mockado (``socket.create_connection``
trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_network as network
from garbage_intel.net import FetchResult

IP = "8.8.8.8"
IPV6 = "2001:4860:4860::8888"
PREFIX = "8.8.8.0/24"
ASN = 15169

ALL_KEYS = {
    "CLOUDFLARE_API_TOKEN": "test-cloudflare-token",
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


# --- Stub de socket (whois porta 43) ----------------------------------------

class _FakeSocket:
    """Socket falso: devolve os bytes da resposta em pedaços e registra o envio."""

    def __init__(self, response: bytes):
        self.response = response
        self.sent = b""
        self.closed = False

    def sendall(self, data: bytes):
        self.sent += data

    def recv(self, size: int) -> bytes:
        chunk, self.response = self.response[:size], self.response[size:]
        return chunk

    def close(self):
        self.closed = True


class _NetworkTestCase(unittest.TestCase):
    """Base: instala o stub de FETCH, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = network.FETCH
        self.stub = _StubFetch(self.routes)
        network.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        network.FETCH = self._orig_fetch

    def patch_whois(self, response: bytes):
        """Instala um socket falso que devolve ``response``; retorna o socket."""
        fake = _FakeSocket(response)
        patcher = mock.patch("socket.create_connection", return_value=fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_ip_valido_e_invalido(self):
        self.assertEqual(network._require_ip(IP), IP)
        self.assertEqual(network._require_ip(IPV6), IPV6)
        with self.assertRaises(ValidationError):
            network._require_ip("999.1.1.1")
        with self.assertRaises(ValidationError):
            network._require_ip("nao-e-ip")

    def test_prefixo_valido_e_invalido(self):
        self.assertEqual(network._require_prefix(PREFIX), PREFIX)
        with self.assertRaises(ValidationError):
            network._require_prefix("8.8.8.8/33")
        with self.assertRaises(ValidationError):
            network._require_prefix("nao-e-prefixo")

    def test_asn_int_str_e_as(self):
        self.assertEqual(network._require_asn(15169), 15169)
        self.assertEqual(network._require_asn("15169"), 15169)
        self.assertEqual(network._require_asn("AS15169"), 15169)
        self.assertEqual(network._require_asn("as15169"), 15169)
        with self.assertRaises(ValidationError):
            network._require_asn("AS-1")
        with self.assertRaises(ValidationError):
            network._require_asn(4294967296)
        with self.assertRaises(ValidationError):
            network._require_asn(True)

    def test_parse_radb_objects(self):
        text = (
            "% comentário\n"
            "aut-num:        AS15169\n"
            "as-name:        GOOGLE\n"
            "descr:          Google LLC\n"
            "descr:          Segunda linha\n"
            "\n"
            "route:          8.8.8.0/24\n"
            "origin:         AS15169\n"
        )
        objects = network._parse_radb_objects(text)
        self.assertEqual(len(objects), 2)
        self.assertEqual(objects[0]["aut-num"], "AS15169")
        self.assertEqual(objects[0]["descr"], ["Google LLC", "Segunda linha"])
        self.assertEqual(objects[1]["origin"], "AS15169")

    def test_parse_cymru_response(self):
        text = (
            "AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n"
            "15169   | 8.8.8.8          | 8.8.8.0/24          | US | arin     | 1992-12-01 | GOOGLE, US\n"
        )
        results = network._parse_cymru_response(text)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["asn"], 15169)
        self.assertEqual(results[0]["prefix"], "8.8.8.0/24")
        self.assertEqual(results[0]["as_name"], "GOOGLE, US")

    def test_parse_delegated_line(self):
        record = network._parse_delegated_line(
            "ripencc|BR|ipv4|192.0.2.0|256|20200101|allocated|"
        )
        self.assertEqual(record["type"], "ipv4")
        self.assertEqual(record["start"], "192.0.2.0")
        self.assertIsNone(network._parse_delegated_line("# comentário"))
        self.assertIsNone(network._parse_delegated_line("ripencc|BR|ipv4|192.0.2.0"))


# --- Cloudflare Radar -------------------------------------------------------

def _radar_dispatch(url: str):
    if "/radar/bgp/top/ases" in url:
        return 200, {"success": True, "result": [
            {"asn": 15169, "name": "GOOGLE", "route_count": 1234},
        ]}, {}
    if "/radar/annotations/outages/locations" in url:
        return 200, {"success": True, "result": [
            {"id": "out1", "name": "Teste", "locations": ["BR"]},
        ]}, {}
    if "/radar/bgp/routes/ases/" in url:
        return 200, {"success": True, "result": [
            {"prefix": "8.8.8.0/24", "asns": [15169]},
        ]}, {}
    if "/radar/bgp/routes/prefix/" in url:
        return 200, {"success": True, "result": [
            {"prefix": "8.8.8.0/24", "asns": [15169]},
        ]}, {}
    return 200, {"success": False, "errors": [{"message": "erro de teste"}]}, {}


class TestCloudflareRadar(_NetworkTestCase):
    routes = {"https://api.cloudflare.com/client/v4/radar/": _radar_dispatch}

    def test_asn_routes_sucesso(self):
        result = network.cloudflare_radar_asn_routes(ASN)
        self.assertTrue(result["ok"])
        self.assertEqual(result["routes"][0]["prefix"], "8.8.8.0/24")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.cloudflare.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-cloudflare-token")

    def test_asn_routes_como_string(self):
        result = network.cloudflare_radar_asn_routes("AS15169")
        self.assertTrue(result["ok"])
        self.assertIn("/AS15169", self.stub.calls[-1][0])

    def test_prefix_routes_sucesso(self):
        result = network.cloudflare_radar_prefix_routes(PREFIX)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertIn("8.8.8.0%2F24", self.stub.calls[-1][0])

    def test_top_asns_sucesso(self):
        result = network.cloudflare_radar_bgp_top_asns(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["top_asns"][0]["asn"], 15169)
        self.assertIn("limit=5", self.stub.calls[-1][0])

    def test_outages_sucesso(self):
        result = network.cloudflare_radar_outages()
        self.assertTrue(result["ok"])
        self.assertEqual(result["outages"][0]["id"], "out1")

    def test_sem_token(self):
        with mock.patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": ""}):
            result = network.cloudflare_radar_asn_routes(ASN)
        self.assertFalse(result["ok"])
        self.assertIn("CLOUDFLARE_API_TOKEN", result["error"])

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.cloudflare_radar_asn_routes("AS-1")

    def test_prefixo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.cloudflare_radar_prefix_routes("invalido")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.cloudflare_radar_bgp_top_asns(limit=0)


class TestCloudflareRadarErrors(_NetworkTestCase):
    routes = {"https://api.cloudflare.com/client/v4/radar/": (
        429, {"success": False, "errors": [{"message": "rate limit"}]},
        {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = network.cloudflare_radar_asn_routes(ASN)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


class TestCloudflareRadarNotFound(_NetworkTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = network.cloudflare_radar_asn_routes(ASN)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["routes"], [])


class TestCloudflareRadarEnvelopeError(_NetworkTestCase):
    routes = {"https://api.cloudflare.com/client/v4/radar/bgp/routes/ases/AS99999": (
        200, {"success": False, "errors": [{"message": "erro de teste"}]}, {},
    )}

    def test_envelope_success_false_nao_levanta(self):
        result = network.cloudflare_radar_asn_routes(99999)
        self.assertFalse(result["ok"])
        self.assertIn("erro de teste", result["error"])


# --- Hurricane Electric -----------------------------------------------------

class TestHurricaneElectric(unittest.TestCase):
    def test_ip_search_monta_url(self):
        result = network.he_ip_search(IP)
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://bgp.he.net/ip/8.8.8.8")
        self.assertEqual(result["source"], "hurricane_electric")

    def test_asn_search_monta_url(self):
        result = network.he_asn_search("AS15169")
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://bgp.he.net/AS15169")

    def test_prefix_search_monta_url(self):
        result = network.he_prefix_search(PREFIX)
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://bgp.he.net/net/8.8.8.0%2F24")

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.he_ip_search("nao-e-ip")

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.he_asn_search("AS-1")

    def test_prefixo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.he_prefix_search("8.8.8.8/99")


# --- RADb (whois) -----------------------------------------------------------

RADB_AUTNUM = (
    "aut-num:        AS15169\n"
    "as-name:        GOOGLE\n"
    "descr:          Google LLC\n"
    "mnt-by:         MAINT-AS15169\n"
    "\n"
)
RADB_ROUTE = (
    "route:          8.8.8.0/24\n"
    "origin:         AS15169\n"
    "mnt-by:         MAINT-AS15169\n"
    "\n"
)


class TestRadb(_NetworkTestCase):
    routes = {}

    def test_lookup_sucesso(self):
        fake = self.patch_whois((RADB_AUTNUM + RADB_ROUTE).encode())
        result = network.radb_lookup("AS15169")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(len(result["objects"]), 2)
        self.assertIn(b"AS15169", fake.sent)
        self.assertTrue(fake.closed)

    def test_aut_num_sucesso(self):
        self.patch_whois(RADB_AUTNUM.encode())
        result = network.radb_aut_num(ASN)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["objects"][0]["as-name"], "GOOGLE")

    def test_route_sucesso(self):
        self.patch_whois(RADB_ROUTE.encode())
        result = network.radb_route(PREFIX)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["objects"][0]["origin"], "AS15169")

    def test_vazio_vira_found_false(self):
        self.patch_whois(b"% no entries found\n")
        result = network.radb_aut_num(ASN)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_query_insegura_levanta(self):
        with self.assertRaises(ValidationError):
            network.radb_lookup("AS15169\n!s")
        with self.assertRaises(ValidationError):
            network.radb_lookup("")

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.radb_aut_num("AS-1")

    def test_prefixo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.radb_route("invalido")


class TestRadbWhoisError(_NetworkTestCase):
    routes = {}

    def test_falha_de_conexao_nao_levanta(self):
        with mock.patch("socket.create_connection", side_effect=OSError("refused")):
            result = network.radb_aut_num(ASN)
        self.assertFalse(result["ok"])
        self.assertIn("whois.radb.net", result["error"])


# --- RouteViews -------------------------------------------------------------

class TestRouteViews(_NetworkTestCase):
    routes = {
        "https://api.routeviews.org/v1/prefix/": (
            200, {"prefix": "8.8.8.0/24", "origin_asns": [15169],
                  "collectors": ["route-views2"]}, {},
        ),
        "https://api.routeviews.org/v1/asn/": (
            200, {"asn": 15169, "prefixes": ["8.8.8.0/24", "8.8.4.0/24"]}, {},
        ),
    }

    def test_prefix_origin_sucesso(self):
        result = network.routeviews_prefix_origin(PREFIX)
        self.assertTrue(result["ok"])
        self.assertEqual(result["origin_asns"], [15169])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.routeviews.org", kwargs["allowed_hosts"])

    def test_asn_prefixes_sucesso(self):
        result = network.routeviews_asn_prefixes("AS15169")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["prefixes"]), 2)

    def test_prefixo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.routeviews_prefix_origin("invalido")

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.routeviews_asn_prefixes("AS-1")


class TestRouteViewsNotFound(_NetworkTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = network.routeviews_prefix_origin(PREFIX)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["origin_asns"], [])


class TestRouteViewsHttpError(_NetworkTestCase):
    routes = {"https://api.routeviews.org/v1/prefix/": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = network.routeviews_prefix_origin(PREFIX)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- RIR delegated stats ----------------------------------------------------

DELEGATED_RIPE = (
    "# comentário\n"
    "ripencc|BR|ipv4|192.0.2.0|256|20200101|allocated|\n"
    "ripencc|BR|ipv6|2001:db8::|32|20200101|allocated|\n"
    "ripencc|BR|asn|64500|16|20200101|allocated|\n"
    "ripencc|US|ipv4|198.51.100.0|256|20200101|allocated|\n"
)


class TestRirDelegated(_NetworkTestCase):
    routes = {
        "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest": (
            200, DELEGATED_RIPE.encode(), {},
        ),
    }

    def test_busca_por_ip_sucesso(self):
        result = network.rir_delegated_lookup("ripe", value="192.0.2.10")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["records"][0]["start"], "192.0.2.0")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("ftp.ripe.net", kwargs["allowed_hosts"])

    def test_busca_por_prefixo_ipv6(self):
        result = network.rir_delegated_lookup("ripe", value="2001:db8:1::/48")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["records"][0]["type"], "ipv6")

    def test_busca_por_asn(self):
        result = network.rir_delegated_lookup("ripe", value="AS64505")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["records"][0]["start"], "64500")

    def test_sem_filtro_lista_tudo_ate_limite(self):
        result = network.rir_delegated_lookup("ripe", limit=2)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["records"]), 2)

    def test_filtro_por_tipo(self):
        result = network.rir_delegated_lookup("ripe", kind="asn")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["records"]), 1)
        self.assertEqual(result["records"][0]["type"], "asn")

    def test_sem_resultado(self):
        result = network.rir_delegated_lookup("ripe", value="203.0.113.1")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_rir_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.rir_delegated_lookup("rir-inexistente")

    def test_tipo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.rir_delegated_lookup("ripe", kind="mac")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.rir_delegated_lookup("ripe", limit=0)


class TestRirDelegatedHttpError(_NetworkTestCase):
    routes = {"https://ftp.ripe.net/": (404, None, {})}

    def test_404_nao_levanta(self):
        result = network.rir_delegated_lookup("ripe")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 404)


# --- Team Cymru (whois) -----------------------------------------------------

CYMRU_RESPONSE = (
    "AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n"
    "15169   | 8.8.8.8          | 8.8.8.0/24          | US | arin     | 1992-12-01 | GOOGLE, US\n"
    "15169   | 8.8.4.4          | 8.8.4.0/24          | US | arin     | 1992-12-01 | GOOGLE, US\n"
)


class TestTeamCymru(_NetworkTestCase):
    routes = {}

    def test_ip_to_asn_sucesso(self):
        fake = self.patch_whois(CYMRU_RESPONSE.encode())
        result = network.cymru_ip_to_asn(IP)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["results"][0]["asn"], 15169)
        self.assertEqual(result["results"][0]["prefix"], "8.8.8.0/24")
        # o protocolo begin/verbose/ip/end foi enviado
        self.assertEqual(fake.sent, b"begin\nverbose\n8.8.8.8\nend\r\n")

    def test_bulk_sucesso(self):
        fake = self.patch_whois(CYMRU_RESPONSE.encode())
        result = network.cymru_ip_to_asn_bulk(["8.8.8.8", "8.8.4.4"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["results"]), 2)
        self.assertIn(b"8.8.8.8\n8.8.4.4", fake.sent)

    def test_vazio_vira_found_false(self):
        self.patch_whois(b"")
        result = network.cymru_ip_to_asn(IP)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.cymru_ip_to_asn("nao-e-ip")

    def test_bulk_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            network.cymru_ip_to_asn_bulk([])

    def test_bulk_muitos_ips_levanta(self):
        with self.assertRaises(ValidationError):
            network.cymru_ip_to_asn_bulk(["8.8.8.8"] * 101)

    def test_bulk_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.cymru_ip_to_asn_bulk(["8.8.8.8", "invalido"])


class TestTeamCymruWhoisError(_NetworkTestCase):
    routes = {}

    def test_falha_de_conexao_nao_levanta(self):
        with mock.patch("socket.create_connection", side_effect=OSError("timeout")):
            result = network.cymru_ip_to_asn(IP)
        self.assertFalse(result["ok"])
        self.assertIn("whois.cymru.com", result["error"])


# --- bgp.tools (dumps) ------------------------------------------------------

ASNS_CSV = (
    "15169,GOOGLE,Google LLC\n"
    "13335,CLOUDFLARE,Cloudflare Inc\n"
)
TABLE_JSONL = (
    '{"prefix": "8.8.8.0/24", "asn": 15169, "as_name": "GOOGLE", "description": "Google LLC"}\n'
    '{"prefix": "8.8.4.0/24", "asn": 15169, "as_name": "GOOGLE", "description": "Google LLC"}\n'
    '{"prefix": "1.1.1.0/24", "asn": 13335, "as_name": "CLOUDFLARE", "description": "Cloudflare"}\n'
)


class TestBgpTools(_NetworkTestCase):
    routes = {
        "https://bgp.tools/asns.csv": (200, ASNS_CSV.encode(), {}),
        "https://bgp.tools/table.jsonl": (200, TABLE_JSONL.encode(), {}),
    }

    def test_asn_sucesso(self):
        result = network.bgptools_asn(ASN)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "GOOGLE")
        self.assertEqual(result["description"], "Google LLC")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("bgp.tools", kwargs["allowed_hosts"])

    def test_asn_como_string(self):
        result = network.bgptools_asn("AS13335")
        self.assertTrue(result["ok"])
        self.assertEqual(result["name"], "CLOUDFLARE")

    def test_asn_nao_encontrado(self):
        result = network.bgptools_asn(99999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_prefix_sucesso(self):
        result = network.bgptools_prefix(PREFIX)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["asn"], 15169)

    def test_prefix_pai_casa_subprefixos(self):
        result = network.bgptools_prefix("8.8.0.0/20", limit=10)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["entries"]), 2)

    def test_prefix_nao_encontrado(self):
        result = network.bgptools_prefix("203.0.113.0/24")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.bgptools_asn("AS-1")

    def test_prefixo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.bgptools_prefix("invalido")


class TestBgpToolsHttpError(_NetworkTestCase):
    routes = {"https://bgp.tools/asns.csv": (403, None, {})}

    def test_403_nao_levanta(self):
        result = network.bgptools_asn(ASN)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- CAIDA AS Rank ----------------------------------------------------------

class TestCaidaAsrank(_NetworkTestCase):
    routes = {
        "https://api.asrank.caida.org/v2/restful/asns/AS15169": (
            200, {"data": {"asn": "AS15169", "rank": 1,
                           "organization": "Google LLC", "country": "US",
                           "cone": {"numberPrefixes": 500, "numberAsns": 300},
                           "asnDegree": {"total": 42}}}, {},
        ),
        "https://api.asrank.caida.org/v2/restful/asns?": (
            200, {"data": {"edges": [
                {"node": {"asn": "AS15169", "rank": 1,
                          "organization": "Google LLC", "country": "US"}},
                {"node": {"asn": "AS13335", "rank": 2,
                          "organization": "Cloudflare", "country": "US"}},
            ]}}, {},
        ),
    }

    def test_asn_sucesso(self):
        result = network.caida_asrank_asn(ASN)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["rank"], 1)
        self.assertEqual(result["organization"], "Google LLC")
        self.assertEqual(result["cone_prefixes"], 500)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.asrank.caida.org", kwargs["allowed_hosts"])

    def test_top_sucesso(self):
        result = network.caida_asrank_top(limit=2)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["top_asns"]), 2)
        self.assertEqual(result["top_asns"][1]["asn"], 13335)

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.caida_asrank_asn("AS-1")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.caida_asrank_top(limit=101)


class TestCaidaAsrankNotFound(_NetworkTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = network.caida_asrank_asn(ASN)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- BGP Ranking (CIRCL) ----------------------------------------------------

class TestBgpRanking(_NetworkTestCase):
    routes = {
        "https://bgp-ranking.circl.lu/json/asn/": (
            200, {"asn": 15169, "rank": 5, "asn_description": "GOOGLE, US",
                  "position": 3, "history": [{"date": "2026-12-01", "rank": 5}]}, {},
        ),
    }

    def test_asn_sucesso(self):
        result = network.bgp_ranking_asn(ASN)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["rank"], 5)
        self.assertEqual(result["asn_description"], "GOOGLE, US")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("bgp-ranking.circl.lu", kwargs["allowed_hosts"])

    def test_asn_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.bgp_ranking_asn("AS-1")


class TestBgpRankingInvalidJson(_NetworkTestCase):
    routes = {"https://bgp-ranking.circl.lu/json/asn/": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = network.bgp_ranking_asn(ASN)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- ip.guide ---------------------------------------------------------------

class TestIpGuide(_NetworkTestCase):
    routes = {
        "https://ip.guide/8.8.8.8": (
            200, {"ip": "8.8.8.8",
                  "network": {"autonomous_system": {"number": 15169, "name": "GOOGLE"},
                              "organization": "Google LLC",
                              "prefix": "8.8.8.0/24"},
                  "location": {"country": "United States", "country_code": "US",
                               "city": "Mountain View", "latitude": 37.386,
                               "longitude": -122.0838, "timezone": "America/Los_Angeles"}}, {},
        ),
    }

    def test_lookup_sucesso(self):
        result = network.ipguide_lookup(IP)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["city"], "Mountain View")
        self.assertEqual(result["latitude"], 37.386)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("ip.guide", kwargs["allowed_hosts"])

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.ipguide_lookup("nao-e-ip")


class TestIpGuideNotFound(_NetworkTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = network.ipguide_lookup(IP)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- ipwho.is ---------------------------------------------------------------

class TestIpwhois(_NetworkTestCase):
    routes = {
        "https://ipwho.is/8.8.8.8": (
            200, {"success": True, "ip": "8.8.8.8", "type": "IPv4",
                  "continent": "North America", "country": "United States",
                  "country_code": "US", "region": "California",
                  "city": "Mountain View", "latitude": 37.386,
                  "longitude": -122.0838, "postal": "94035",
                  "timezone": {"id": "America/Los_Angeles", "abbr": "PST"},
                  "connection": {"asn": 15169, "org": "Google LLC",
                                 "isp": "Google LLC", "domain": "google.com"}}, {},
        ),
    }

    def test_lookup_sucesso(self):
        result = network.ipwhois_lookup(IP)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["asn"], 15169)
        self.assertEqual(result["isp"], "Google LLC")
        self.assertEqual(result["timezone"], "America/Los_Angeles")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("ipwho.is", kwargs["allowed_hosts"])

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.ipwhois_lookup("nao-e-ip")


class TestIpwhoisFailure(_NetworkTestCase):
    routes = {"https://ipwho.is/": (
        200, {"success": False, "message": "Reserved IP address"}, {},
    )}

    def test_success_false_nao_levanta(self):
        result = network.ipwhois_lookup("127.0.0.1")
        self.assertFalse(result["ok"])
        self.assertIn("Reserved", result["error"])


# --- Zippopotam.us ----------------------------------------------------------

class TestZippopotam(_NetworkTestCase):
    routes = {
        "https://api.zippopotam.us/br/": (
            200, {"post code": "22290-140", "country": "Brazil",
                  "places": [{"place name": "Rio de Janeiro", "state": "Rio de Janeiro",
                              "state abbreviation": "RJ", "latitude": "-22.95",
                              "longitude": "-43.18"}]}, {},
        ),
    }

    def test_lookup_sucesso(self):
        result = network.zippopotam_lookup("BR", "22290-140")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["places"][0]["place_name"], "Rio de Janeiro")
        self.assertEqual(result["places"][0]["state_abbreviation"], "RJ")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.zippopotam.us", kwargs["allowed_hosts"])
        self.assertIn("/br/22290-140", self.stub.calls[-1][0])

    def test_pais_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.zippopotam_lookup("BRA", "22290-140")
        with self.assertRaises(ValidationError):
            network.zippopotam_lookup("", "22290-140")

    def test_cep_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            network.zippopotam_lookup("br", "!!!")
        with self.assertRaises(ValidationError):
            network.zippopotam_lookup("br", "")


class TestZippopotamNotFound(_NetworkTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = network.zippopotam_lookup("br", "00000-000")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["places"], [])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in network.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(network.__all__))
        self.assertEqual(len(network.SOURCES), 12)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in network.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(network, name)), name)

    def test_somente_cloudflare_precisa_de_chave(self):
        self.assertTrue(network.SOURCES["cloudflare_radar"]["needs_key"])
        for key, source in network.SOURCES.items():
            if key != "cloudflare_radar":
                self.assertFalse(source["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(network.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
