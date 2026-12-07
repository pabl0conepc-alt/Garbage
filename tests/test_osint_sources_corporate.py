"""Testes de osint_sources_corporate (empresas e registros públicos), sem rede ao vivo.

O FETCH do módulo é trocado por stubs que devolvem FetchResult sintético;
os datasets locais (ICIJ e OpenSanctions) usam arquivos temporários com
conteúdo sintético criado no próprio teste.
"""

import csv
import hashlib
import io
import json
import os
import tempfile
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_corporate as corp
from garbage_intel.net import FetchResult

OC_COMPANIES_BODY = {
    "results": {
        "companies": [
            {"company": {"name": "ACME TRADING CO", "company_number": "01234567",
                         "jurisdiction_code": "gb", "company_type": "Private Limited Company",
                         "current_status": "Active"}},
            {"company": {"name": "ACME HOLDINGS LTD", "company_number": "07654321",
                         "jurisdiction_code": "gb", "current_status": "Active"}},
        ],
        "total_count": 2,
    }
}

OC_COMPANY_BODY = {
    "results": {
        "company": {"name": "ACME TRADING CO", "company_number": "01234567",
                    "jurisdiction_code": "gb", "current_status": "Active",
                    "incorporation_date": "2010-01-01",
                    "registered_address_in_full": "1 Example Street, London"},
    }
}

OC_OFFICERS_BODY = {
    "results": {
        "officers": [
            {"officer": {"name": "MARIA DA SILVA", "officer_role": "director",
                         "jurisdiction_code": "gb"}},
        ],
        "total_count": 1,
    }
}

EU_REGIMES_BODY = [
    {"id": "RUS", "name": "Russia", "measures": ["asset freeze", "travel ban"]},
    {"id": "IRN", "name": "Iran", "measures": ["asset freeze"]},
]

EU_REGIME_BODY = {
    "id": "RUS",
    "name": "Russia",
    "measures": ["asset freeze", "travel ban"],
    "legal_acts": ["Regulamento (UE) 269/2014"],
}

OPENFIGI_BODY = [
    {"data": [{"figi": "BBG000B9XRY4", "name": "APPLE INC", "ticker": "AAPL",
               "exchCode": "US", "marketSector": "Equity", "securityType": "Common Stock"}]},
    {"error": "No identifier found."},
]

ICIJ_CSV = (
    "node_id,node_type,name,countries,jurisdiction\n"
    "1,Entity,ACME TRADING CO,GB,GB\n"
    "2,Officer,MARIA DA SILVA,BR,BR\n"
    "3,Intermediary,EXEMPLO CONSULTORIA LTDA,BR,PA\n"
    "4,Entity,OUTRA EMPRESA SA,BR,BR\n"
)

OPENSANCTIONS_JSONL = "\n".join([
    json.dumps({"id": "1", "schema": "Company", "caption": "ACME TRADING CO",
                "datasets": ["default"], "topics": ["sanction"],
                "properties": {"name": ["ACME TRADING CO"], "alias": ["ACME TRADING COMPANY"]}}),
    json.dumps({"id": "2", "schema": "Person", "caption": "MARIA DA SILVA",
                "datasets": ["default"], "topics": ["sanction"],
                "properties": {"name": ["MARIA DA SILVA"]}}),
    json.dumps({"id": "3", "schema": "Company", "caption": "OUTRA EMPRESA SA",
                "datasets": ["default"], "topics": [],
                "properties": {"name": ["OUTRA EMPRESA SA"]}}),
]) + "\n"


def result(url, status, body, headers=None):
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


def stub_fetch(mapping):
    """Stub de FETCH: devolve o FetchResult da URL (por prefixo) ou 404."""

    def fetch(url, **options):
        assert options.get("allowed_hosts"), "allowed_hosts precisa ser explícito"
        for prefix, (status, payload, headers) in mapping.items():
            if url.startswith(prefix):
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                return result(url, status, body, headers)
        return result(url, 404, b"{}")

    return fetch


def stub_fetch_error(status, headers=None, body=b"{}"):
    def fetch(url, **options):
        return result(url, status, body, headers)

    return fetch


class OpenCorporatesTests(unittest.TestCase):
    def setUp(self):
        self._old_fetch = corp.FETCH
        os.environ.pop("OPENCORPORATES_API_KEY", None)

    def tearDown(self):
        corp.FETCH = self._old_fetch
        os.environ.pop("OPENCORPORATES_API_KEY", None)

    def test_search_companies_success(self):
        corp.FETCH = stub_fetch({
            "https://api.opencorporates.com/v0.4/companies/search": (200, OC_COMPANIES_BODY, {}),
        })
        out = corp.opencorporates_search_companies("ACME")
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "opencorporates")
        self.assertEqual(out["total_count"], 2)
        self.assertEqual(out["companies"][0]["name"], "ACME TRADING CO")
        self.assertFalse(out["authenticated"])

    def test_search_companies_with_jurisdiction_and_key(self):
        os.environ["OPENCORPORATES_API_KEY"] = "chave-sintetica"
        seen = {}

        def fetch(url, **options):
            seen["url"] = url
            self.assertEqual(options.get("allowed_hosts"), ("api.opencorporates.com",))
            return result(url, 200, json.dumps(OC_COMPANIES_BODY).encode("utf-8"))

        corp.FETCH = fetch
        out = corp.opencorporates_search_companies("ACME", jurisdiction_code="gb")
        self.assertTrue(out["ok"])
        self.assertIn("jurisdiction_code=gb", seen["url"])
        self.assertIn("api_token=chave-sintetica", seen["url"])
        self.assertTrue(out["authenticated"])

    def test_search_companies_rate_limit(self):
        corp.FETCH = stub_fetch_error(
            429, headers={"Retry-After": "120", "X-RateLimit-Remaining": "0"}, body=b"{}"
        )
        out = corp.opencorporates_search_companies("ACME")
        self.assertFalse(out["ok"])
        self.assertEqual(out["source"], "opencorporates")
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["status"], 429)
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 120)
        self.assertEqual(out["rate_limit"]["remaining"], "0")

    def test_search_companies_http_error(self):
        corp.FETCH = stub_fetch_error(403)
        out = corp.opencorporates_search_companies("ACME")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)
        self.assertFalse(out["rate_limited"])

    def test_search_companies_invalid_json(self):
        corp.FETCH = stub_fetch_error(200, body=b"isto nao e json")
        out = corp.opencorporates_search_companies("ACME")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])

    def test_search_companies_invalid_input(self):
        for bad in ("", "   ", None, 123):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                corp.opencorporates_search_companies(bad)
        with self.assertRaises(ValidationError):
            corp.opencorporates_search_companies("ACME", jurisdiction_code="XX!")
        with self.assertRaises(ValidationError):
            corp.opencorporates_search_companies("ACME", limit=0)

    def test_company_success_and_not_found(self):
        corp.FETCH = stub_fetch({
            "https://api.opencorporates.com/v0.4/companies/gb/01234567": (200, OC_COMPANY_BODY, {}),
        })
        out = corp.opencorporates_company("gb", "01234567")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["company"]["name"], "ACME TRADING CO")

        corp.FETCH = stub_fetch_error(404)
        out = corp.opencorporates_company("gb", "99999999")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_company_invalid_input(self):
        with self.assertRaises(ValidationError):
            corp.opencorporates_company("gb!", "01234567")
        with self.assertRaises(ValidationError):
            corp.opencorporates_company("gb", "")

    def test_search_officers_success(self):
        corp.FETCH = stub_fetch({
            "https://api.opencorporates.com/v0.4/officers/search": (200, OC_OFFICERS_BODY, {}),
        })
        out = corp.opencorporates_search_officers("MARIA")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_count"], 1)
        self.assertEqual(out["officers"][0]["name"], "MARIA DA SILVA")

    def test_search_officers_rate_limit(self):
        corp.FETCH = stub_fetch_error(429, headers={"retry-after": "30"})
        out = corp.opencorporates_search_officers("MARIA")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 30)


class IcijTests(unittest.TestCase):
    def test_dataset_url(self):
        out = corp.icij_offshore_dataset_url()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "icij_offshore_leaks")
        self.assertIn("offshoreleaks.icij.org", out["dataset_url"])
        self.assertIn("entities", out["files"])
        self.assertIn("relationships", out["files"])

    def test_search_url(self):
        out = corp.icij_offshore_search_url("ACME TRADING")
        self.assertTrue(out["ok"])
        self.assertIn("offshoreleaks.icij.org/search", out["url"])
        self.assertIn("ACME", out["url"])
        with self.assertRaises(ValidationError):
            corp.icij_offshore_search_url("")

    def test_search_csv_success(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as handle:
            handle.write(ICIJ_CSV)
            path = handle.name
        try:
            out = corp.icij_offshore_search_csv(path, "acme")
            self.assertTrue(out["ok"])
            self.assertEqual(out["count"], 1)
            self.assertEqual(out["matches"][0]["name"], "ACME TRADING CO")
            self.assertEqual(out["scanned_rows"], 4)
            # Busca sem acento casa com nome acentuado e filtro por tipo.
            out = corp.icij_offshore_search_csv(path, "exemplo", node_type="Intermediary")
            self.assertEqual(out["count"], 1)
            out = corp.icij_offshore_search_csv(path, "exemplo", node_type="Entity")
            self.assertEqual(out["count"], 0)
            # Limite respeitado.
            out = corp.icij_offshore_search_csv(path, "a", limit=1)
            self.assertEqual(out["count"], 1)
        finally:
            os.unlink(path)

    def test_search_csv_invalid_input(self):
        with self.assertRaises(ValidationError):
            corp.icij_offshore_search_csv("/nao/existe/arquivo.csv", "ACME")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as handle:
            handle.write("x")
            path = handle.name
        try:
            with self.assertRaises(ValidationError):
                corp.icij_offshore_search_csv(path, "ACME")
        finally:
            os.unlink(path)
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as handle:
            handle.write(ICIJ_CSV)
            path = handle.name
        try:
            with self.assertRaises(ValidationError):
                corp.icij_offshore_search_csv(path, "")
            with self.assertRaises(ValidationError):
                corp.icij_offshore_search_csv(path, "ACME", limit=501)
        finally:
            os.unlink(path)


class OpenSanctionsTests(unittest.TestCase):
    def test_dataset_url(self):
        out = corp.opensanctions_dataset_url()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "opensanctions")
        self.assertIn("data.opensanctions.org", out["files"]["entities_ftm_json"])
        self.assertTrue(out["files"]["entities_ftm_json"].endswith("/default/entities.ftm.json"))
        out = corp.opensanctions_dataset_url("eu_sanctions_map")
        self.assertIn("eu_sanctions_map", out["files"]["entities_ftm_json"])
        with self.assertRaises(ValidationError):
            corp.opensanctions_dataset_url("dataset/invalido")

    def test_search_url(self):
        out = corp.opensanctions_search_url("ACME")
        self.assertTrue(out["ok"])
        self.assertIn("opensanctions.org/search", out["url"])
        with self.assertRaises(ValidationError):
            corp.opensanctions_search_url("   ")

    def test_search_local_jsonl_success(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            handle.write(OPENSANCTIONS_JSONL)
            path = handle.name
        try:
            out = corp.opensanctions_search_local(path, "acme")
            self.assertTrue(out["ok"])
            self.assertEqual(out["count"], 1)
            self.assertEqual(out["matches"][0]["caption"], "ACME TRADING CO")
            self.assertIn("ACME TRADING COMPANY", out["matches"][0]["names"])
            self.assertEqual(out["scanned_rows"], 3)
            # Filtro por schema.
            out = corp.opensanctions_search_local(path, "maria", schema="Person")
            self.assertEqual(out["count"], 1)
            out = corp.opensanctions_search_local(path, "maria", schema="Company")
            self.assertEqual(out["count"], 0)
            # Busca sem acento.
            out = corp.opensanctions_search_local(path, "outra empresa")
            self.assertEqual(out["count"], 1)
        finally:
            os.unlink(path)

    def test_search_local_json_array(self):
        payload = json.loads("[" + OPENSANCTIONS_JSONL.replace("\n", ",").rstrip(",") + "]")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(payload, handle)
            path = handle.name
        try:
            out = corp.opensanctions_search_local(path, "acme")
            self.assertEqual(out["count"], 1)
        finally:
            os.unlink(path)

    def test_search_local_invalid_input(self):
        with self.assertRaises(ValidationError):
            corp.opensanctions_search_local("/nao/existe/dataset.json", "ACME")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            handle.write(OPENSANCTIONS_JSONL)
            path = handle.name
        try:
            with self.assertRaises(ValidationError):
                corp.opensanctions_search_local(path, "")
        finally:
            os.unlink(path)


class EuSanctionsMapTests(unittest.TestCase):
    def setUp(self):
        self._old_fetch = corp.FETCH

    def tearDown(self):
        corp.FETCH = self._old_fetch

    def test_regimes_success(self):
        corp.FETCH = stub_fetch({
            "https://sanctionsmap.eu/api/v1/regime": (200, EU_REGIMES_BODY, {}),
        })
        out = corp.eu_sanctions_map_regimes()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "eu_sanctions_map")
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["regimes"][0]["id"], "RUS")

    def test_regimes_dict_payload(self):
        corp.FETCH = stub_fetch({
            "https://sanctionsmap.eu/api/v1/regime": (200, {"regimes": EU_REGIMES_BODY}, {}),
        })
        out = corp.eu_sanctions_map_regimes()
        self.assertEqual(out["count"], 2)

    def test_regimes_rate_limit(self):
        corp.FETCH = stub_fetch_error(429, headers={"Retry-After": "60"})
        out = corp.eu_sanctions_map_regimes()
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 60)

    def test_regimes_http_error(self):
        corp.FETCH = stub_fetch_error(503)
        out = corp.eu_sanctions_map_regimes()
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 503)

    def test_regime_success(self):
        corp.FETCH = stub_fetch({
            "https://sanctionsmap.eu/api/v1/regime/RUS": (200, EU_REGIME_BODY, {}),
        })
        out = corp.eu_sanctions_map_regime("RUS")
        self.assertTrue(out["ok"])
        self.assertEqual(out["regime"]["name"], "Russia")
        self.assertIn("269/2014", out["regime"]["legal_acts"][0])

    def test_regime_invalid_input(self):
        with self.assertRaises(ValidationError):
            corp.eu_sanctions_map_regime("")
        with self.assertRaises(ValidationError):
            corp.eu_sanctions_map_regime("RUS/EU")


class OpenFigiTests(unittest.TestCase):
    def setUp(self):
        self._old_fetch = corp.FETCH
        os.environ.pop("OPENFIGI_API_KEY", None)

    def tearDown(self):
        corp.FETCH = self._old_fetch
        os.environ.pop("OPENFIGI_API_KEY", None)

    def test_map_identifiers_success(self):
        seen = {}

        def fetch(url, **options):
            seen["method"] = options.get("method")
            seen["body"] = options.get("body")
            seen["headers"] = options.get("headers")
            self.assertEqual(options.get("allowed_hosts"), ("api.openfigi.com",))
            return result(url, 200, json.dumps(OPENFIGI_BODY).encode("utf-8"))

        corp.FETCH = fetch
        out = corp.openfigi_map_identifiers([
            {"id_type": "ID_ISIN", "id_value": "US4592001014"},
            {"idType": "TICKER", "idValue": "XXXX", "exchCode": "US"},
        ])
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "openfigi")
        self.assertEqual(out["count"], 2)
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(out["results"][0]["data"][0]["figi"], "BBG000B9XRY4")
        self.assertEqual(out["results"][0]["data"][0]["ticker"], "AAPL")
        self.assertEqual(out["results"][1]["error"], "No identifier found.")
        self.assertNotIn("X-OPENFIGI-APIKEY", seen["headers"])
        sent = json.loads(seen["body"].decode("utf-8"))
        self.assertEqual(sent[1]["exchCode"], "US")

    def test_map_identifiers_with_key(self):
        os.environ["OPENFIGI_API_KEY"] = "chave-sintetica"
        seen = {}

        def fetch(url, **options):
            seen["headers"] = options.get("headers")
            return result(url, 200, json.dumps(OPENFIGI_BODY[:1]).encode("utf-8"))

        corp.FETCH = fetch
        out = corp.openfigi_map_identifiers([{"id_type": "ID_ISIN", "id_value": "US4592001014"}])
        self.assertTrue(out["ok"])
        self.assertTrue(out["authenticated"])
        self.assertEqual(seen["headers"]["X-OPENFIGI-APIKEY"], "chave-sintetica")

    def test_map_identifiers_rate_limit(self):
        corp.FETCH = stub_fetch_error(429, headers={"Retry-After": "60"})
        out = corp.openfigi_map_identifiers([{"id_type": "ID_ISIN", "id_value": "US4592001014"}])
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 60)

    def test_map_identifiers_http_error(self):
        corp.FETCH = stub_fetch_error(400, body=b'{"error": "bad request"}')
        out = corp.openfigi_map_identifiers([{"id_type": "ID_ISIN", "id_value": "US4592001014"}])
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 400)

    def test_map_identifiers_invalid_input(self):
        with self.assertRaises(ValidationError):
            corp.openfigi_map_identifiers([])
        with self.assertRaises(ValidationError):
            corp.openfigi_map_identifiers([{"id_type": "ID_DESCONHECIDO", "id_value": "X"}])
        with self.assertRaises(ValidationError):
            corp.openfigi_map_identifiers([{"id_type": "ID_ISIN", "id_value": ""}])
        with self.assertRaises(ValidationError):
            corp.openfigi_map_identifiers([{"id_type": "ID_ISIN", "id_value": "US4592001014"}] * 11)

    def test_isin_to_figi_success(self):
        corp.FETCH = stub_fetch({
            "https://api.openfigi.com/v3/mapping": (200, OPENFIGI_BODY[:1], {}),
        })
        out = corp.openfigi_isin_to_figi("us4592001014")
        self.assertTrue(out["ok"])
        self.assertEqual(out["isin"], "US4592001014")
        self.assertEqual(out["instruments"][0]["figi"], "BBG000B9XRY4")

    def test_isin_to_figi_invalid(self):
        for bad in ("", "US459200101", "US45920010145", "123456789012", None):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                corp.openfigi_isin_to_figi(bad)


class SourcesRegistryTests(unittest.TestCase):
    def test_sources_registry(self):
        self.assertEqual(set(corp.SOURCES), {
            "opencorporates", "icij_offshore_leaks", "opensanctions",
            "eu_sanctions_map", "openfigi",
        })
        for key, entry in corp.SOURCES.items():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIsInstance(entry["needs_key"], bool)
            self.assertIn("free_tier", entry)
            self.assertTrue(entry["functions"])
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(corp, name)), f"{key}.{name}")
                self.assertIn(name, corp.__all__)


if __name__ == "__main__":
    unittest.main()
