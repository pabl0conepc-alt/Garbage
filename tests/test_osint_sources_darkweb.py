"""Testes das fontes de dark web lícita (área 18): fixtures sintéticas.

Nenhum teste usa rede ao vivo: o FETCH do módulo é trocado por um stub
que devolve FetchResult em memória. Cobertura: sucesso, erro HTTP,
rate limit (429 com Retry-After) e entrada inválida. Só diretórios e
métricas públicas: nenhum teste acessa serviço onion.
"""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_darkweb
from garbage_intel.net import FetchResult, NetworkError

ONION_V3 = "a" * 56 + ".onion"
ONION_V3_B = "b" * 56 + ".onion"
ONION_V2 = "c" * 16 + ".onion"


def _result(url, status=200, body=b"", headers=None):
    """Monta um FetchResult sintético."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


def _json_result(url, payload, status=200, headers=None):
    """Monta um FetchResult sintético com corpo JSON."""
    return _result(url, status, json.dumps(payload), headers)


_DIRECTORY_HTML = f"""<html><body><ul>
<li><a href="https://{ONION_V3}/">Serviço Exemplo</a></li>
<li><a href="http://{ONION_V3_B}/">Outro Serviço</a></li>
<li><a href="https://example.com/">Site comum</a></li>
</ul></body></html>"""

_USERSTATS_CSV = (
    "date,country,users,frac\n"
    "2026-12-01,br,1000,0.10\n"
    "2026-12-01,us,2000,0.20\n"
    "2026-12-02,br,1100,0.11\n"
    "2026-12-02,us,2100,0.21\n"
)

_BANDWIDTH_CSV = (
    "date,advbw,read,write\n"
    "2026-12-01,100000,90000,80000\n"
    "2026-12-02,110000,95000,85000\n"
)


class _StubFetch:
    """FETCH falso: responde conforme o mapa host -> FetchResult."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for needle, result in self.mapping.items():
            if needle in url:
                if isinstance(result, Exception):
                    raise result
                if callable(result):
                    return result(url)
                return result
        return _result(url, 404, b"")


class DarkwebTestCase(unittest.TestCase):
    """Base: instala e restaura o FETCH do módulo."""

    def setUp(self):
        self._original_fetch = osint_sources_darkweb.FETCH

    def tearDown(self):
        osint_sources_darkweb.FETCH = self._original_fetch

    def _install(self, mapping):
        stub = _StubFetch(mapping)
        osint_sources_darkweb.FETCH = stub
        return stub


class DarkFailTests(DarkwebTestCase):
    def test_directory_success(self):
        self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        out = osint_sources_darkweb.darkfail_directory()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "dark_fail")
        self.assertEqual(out["count"], 2)
        addresses = [item["address"] for item in out["services"]]
        self.assertIn(ONION_V3, addresses)
        self.assertIn(ONION_V3_B, addresses)
        names = {item["address"]: item["name"] for item in out["services"]}
        self.assertEqual(names[ONION_V3], "Serviço Exemplo")

    def test_directory_ignores_non_onion_links(self):
        self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        out = osint_sources_darkweb.darkfail_directory()
        addresses = [item["address"] for item in out["services"]]
        self.assertNotIn("example.com", addresses)

    def test_lookup_listed(self):
        self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        out = osint_sources_darkweb.darkfail_lookup(ONION_V3)
        self.assertTrue(out["ok"])
        self.assertTrue(out["listed"])
        self.assertEqual(out["onion"], ONION_V3)

    def test_lookup_not_listed(self):
        self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        out = osint_sources_darkweb.darkfail_lookup(ONION_V2)
        self.assertTrue(out["ok"])
        self.assertFalse(out["listed"])

    def test_lookup_normalizes_case(self):
        self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        out = osint_sources_darkweb.darkfail_lookup(ONION_V3.upper())
        self.assertTrue(out["ok"])
        self.assertTrue(out["listed"])

    def test_http_500_returns_error_dict(self):
        self._install({"dark.fail": _result("https://dark.fail/", 500, b"erro")})
        out = osint_sources_darkweb.darkfail_directory()
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 500)

    def test_rate_limit_429_with_retry_after(self):
        self._install({"dark.fail": _result(
            "https://dark.fail/", 429, b"", {"Retry-After": "45"},
        )})
        out = osint_sources_darkweb.darkfail_directory()
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 45)

    def test_network_error_returns_error_dict(self):
        self._install({"dark.fail": NetworkError("timeout")})
        out = osint_sources_darkweb.darkfail_directory()
        self.assertFalse(out["ok"])
        self.assertIn("timeout", out["error"])

    def test_invalid_onion_raises(self):
        for bad in ("", "example.com", "short.onion", "a" * 55 + ".onion",
                    "a" * 57 + ".onion", "0" * 56 + ".onion", None, 123):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_sources_darkweb.darkfail_lookup(bad)

    def test_allowed_hosts_enforced(self):
        stub = self._install({"dark.fail": _result("https://dark.fail/", 200, _DIRECTORY_HTML)})
        osint_sources_darkweb.darkfail_directory()
        self.assertEqual(stub.calls[0][1]["allowed_hosts"], ("dark.fail",))


class TorMetricsTests(DarkwebTestCase):
    def test_user_stats_success_latest_date_only(self):
        self._install({"metrics.torproject.org": _result(
            "https://metrics.torproject.org/userstats-relay-country.csv",
            200, _USERSTATS_CSV,
        )})
        out = osint_sources_darkweb.tor_metrics_user_stats()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "tor_metrics")
        self.assertEqual(out["date"], "2026-12-02")
        self.assertEqual(len(out["rows"]), 2)
        self.assertEqual(out["total_rows"], 4)
        self.assertEqual(out["rows"][0]["country"], "br")

    def test_bandwidth_success_latest_date_only(self):
        self._install({"metrics.torproject.org": _result(
            "https://metrics.torproject.org/bandwidth.csv",
            200, _BANDWIDTH_CSV,
        )})
        out = osint_sources_darkweb.tor_metrics_bandwidth()
        self.assertTrue(out["ok"])
        self.assertEqual(out["date"], "2026-12-02")
        self.assertEqual(len(out["rows"]), 1)
        self.assertEqual(out["rows"][0]["advbw"], "110000")

    def test_http_404_returns_error_dict(self):
        self._install({"metrics.torproject.org": _result(
            "https://metrics.torproject.org/userstats-relay-country.csv",
            404, b"",
        )})
        out = osint_sources_darkweb.tor_metrics_user_stats()
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)

    def test_rate_limit_429(self):
        self._install({"metrics.torproject.org": _result(
            "https://metrics.torproject.org/bandwidth.csv",
            429, b"", {"retry-after": "90"},
        )})
        out = osint_sources_darkweb.tor_metrics_bandwidth()
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 90)

    def test_empty_csv_returns_empty_rows(self):
        self._install({"metrics.torproject.org": _result(
            "https://metrics.torproject.org/bandwidth.csv",
            200, "date,advbw\n",
        )})
        out = osint_sources_darkweb.tor_metrics_bandwidth()
        self.assertTrue(out["ok"])
        self.assertEqual(out["rows"], [])


class TorProjectTests(DarkwebTestCase):
    def test_onion_services_success(self):
        self._install({"torproject.org": _result(
            "https://www.torproject.org/onion-services/",
            200, _DIRECTORY_HTML,
        )})
        out = osint_sources_darkweb.torproject_onion_services()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "tor_project")
        self.assertEqual(out["count"], 2)
        self.assertIn(ONION_V3, [item["address"] for item in out["services"]])

    def test_http_error_returns_error_dict(self):
        self._install({"torproject.org": _result(
            "https://www.torproject.org/onion-services/",
            503, b"erro",
        )})
        out = osint_sources_darkweb.torproject_onion_services()
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 503)

    def test_rate_limit_429(self):
        self._install({"torproject.org": _result(
            "https://www.torproject.org/onion-services/",
            429, b"", {"Retry-After": "15"},
        )})
        out = osint_sources_darkweb.torproject_onion_services()
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 15)

    def test_allowed_hosts_enforced(self):
        stub = self._install({"torproject.org": _result(
            "https://www.torproject.org/onion-services/",
            200, _DIRECTORY_HTML,
        )})
        osint_sources_darkweb.torproject_onion_services()
        self.assertEqual(stub.calls[0][1]["allowed_hosts"], ("torproject.org",))


class OnionScanTests(DarkwebTestCase):
    def test_report_success(self):
        self._install({"onionscan.org": _json_result(
            f"https://onionscan.org/reports/{ONION_V3}.json",
            {"onion": ONION_V3, "findings": ["exposed_service"]},
        )})
        out = osint_sources_darkweb.onionscan_report(ONION_V3)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "onionscan")
        self.assertEqual(out["onion"], ONION_V3)
        self.assertEqual(out["report"]["findings"], ["exposed_service"])

    def test_report_404_returns_error_dict(self):
        self._install({"onionscan.org": _result(
            f"https://onionscan.org/reports/{ONION_V3}.json",
            404, b"{}",
        )})
        out = osint_sources_darkweb.onionscan_report(ONION_V3)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)

    def test_invalid_json_returns_error_dict(self):
        self._install({"onionscan.org": _result(
            f"https://onionscan.org/reports/{ONION_V3}.json",
            200, b"nao-json",
        )})
        out = osint_sources_darkweb.onionscan_report(ONION_V3)
        self.assertFalse(out["ok"])
        self.assertIn("JSON", out["error"])

    def test_rate_limit_429(self):
        self._install({"onionscan.org": _result(
            f"https://onionscan.org/reports/{ONION_V3}.json",
            429, b"", {"Retry-After": "20"},
        )})
        out = osint_sources_darkweb.onionscan_report(ONION_V3)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 20)

    def test_invalid_onion_raises(self):
        for bad in ("", "not-an-onion", ONION_V3.replace("a", "8"), None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_sources_darkweb.onionscan_report(bad)

    def test_v2_onion_accepted(self):
        self._install({"onionscan.org": _json_result(
            f"https://onionscan.org/reports/{ONION_V2}.json",
            {"onion": ONION_V2},
        )})
        out = osint_sources_darkweb.onionscan_report(ONION_V2)
        self.assertTrue(out["ok"])
        self.assertEqual(out["onion"], ONION_V2)


class SourcesCatalogTests(unittest.TestCase):
    def test_sources_covers_all_functions(self):
        sources = osint_sources_darkweb.SOURCES
        self.assertEqual(len(sources), 4)
        for key, entry in sources.items():
            self.assertEqual(set(entry), {"name", "url", "needs_key", "free_tier", "functions"})
            self.assertFalse(entry["needs_key"])
            self.assertTrue(entry["url"].startswith("https://"))
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(osint_sources_darkweb, name, None)), name)
                self.assertIn(name, osint_sources_darkweb.__all__)
        listed = {name for entry in sources.values() for name in entry["functions"]}
        self.assertEqual(len(listed), 6)

    def test_all_exports_present(self):
        for name in osint_sources_darkweb.__all__:
            self.assertTrue(hasattr(osint_sources_darkweb, name), name)


if __name__ == "__main__":
    unittest.main()
