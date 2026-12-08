"""Testes das rotas de catálogo (/api/catalog/*).

Cobre o contrato fixo da integração das funções novas na interface web:
stats, lista/detalhe de candidates (2.947), lista/detalhe das funções OSINT
(152) e lista/detalhe das fontes OSINT (286 ligadas / 1 mapeada / 287
todas). Segue o padrão de tests/test_api.py: servidor local real via
create_server + HTTPConnection.

Referências de dados (só leitura, para fixar os valores esperados):
- garbage_intel/modules/candidates_catalog.py: list_all() = 2.947,
  grupos A 300, B 300, C 350, D 300, E 300, F 299, G 249, H 249, I 250,
  J 350.
- garbage_intel/modules/osint_catalog.py: 152 funções (ex.: profile_url,
  módulo garbage_intel.modules.osint_username, 11 funções no grupo).
- garbage_intel/modules/osint_sources_registry.py: 161 fontes; área
  threat tem 21; primeira fonte: chave "serper", nome "Serper.dev",
  área search, url https://serper.dev, needs_key True.
- garbage_intel/modules/osint_sources2_registry.py: 125 entradas (124
  fontes da seção 19; o Senado Federal aparece duas vezes, legislativa
  e administrativa). Somadas às 161, são 286 ligadas.
- garbage_intel/modules/catalog_data.py: MAPPED_SOURCES com 1 entrada
  ("Relays públicos Nostr", sem conector: exige WebSocket).
- Prioridade (alta/media/baixa) não existe nos catálogos Python: ela é
  atribuída pelo backend. Por isso os testes de prioridade verificam
  consistência (só itens com a prioridade pedida, total dentro do
  intervalo) e não uma contagem exata.
"""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

from garbage_intel.api import create_server
from garbage_intel.store import initialize

GROUPS = {"A": 300, "B": 300, "C": 350, "D": 300, "E": 300,
          "F": 299, "G": 249, "H": 249, "I": 250, "J": 350}
PRIORITIES = {"alta", "media", "baixa"}


class CatalogApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "intel.sqlite3"
        initialize(self.database)
        self.server = create_server(self.database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.port = self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp_dir.cleanup()

    def request(self, method, path, payload=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        body = json.dumps(payload).encode() if payload is not None else None
        request_headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        request_headers.update(headers or {})
        if body is not None:
            request_headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def get(self, path):
        return self.request("GET", path)

    # ------------------------------------------------------------ stats

    def test_stats_returns_exact_counts(self):
        status, body = self.get("/api/catalog/stats")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["candidates"], 2947)
        self.assertEqual(body["osint"], 152)
        self.assertEqual(body["sources"], 286)
        self.assertEqual(body["sources_mapped"], 1)
        self.assertEqual(body["groups"], GROUPS)

    def test_stats_groups_sum_to_candidates_total(self):
        status, body = self.get("/api/catalog/stats")
        self.assertEqual(status, 200)
        self.assertEqual(sum(body["groups"].values()), body["candidates"])

    # -------------------------------------------------------- candidates

    def test_candidates_list_default_total_and_page(self):
        status, body = self.get("/api/catalog/candidates")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["total"], 2947)
        self.assertEqual(body["limit"], 50)
        self.assertEqual(body["offset"], 0)
        self.assertEqual(len(body["items"]), 50)
        for item in body["items"]:
            self.assertIn("name", item)
            self.assertIn("module", item)
            self.assertIn("group", item)
            self.assertIn("priority", item)
            self.assertIn("summary", item)
            self.assertIn(item["group"], GROUPS)
            self.assertIn(item["priority"], PRIORITIES)
            self.assertTrue(item["summary"])

    def test_candidates_pagination_limit_offset(self):
        _, first = self.get("/api/catalog/candidates?limit=10&offset=0")
        status, second = self.get("/api/catalog/candidates?limit=10&offset=10")
        self.assertEqual(status, 200)
        self.assertEqual(second["total"], 2947)
        self.assertEqual(second["limit"], 10)
        self.assertEqual(second["offset"], 10)
        self.assertEqual(len(second["items"]), 10)
        first_names = {item["name"] for item in first["items"]}
        second_names = {item["name"] for item in second["items"]}
        self.assertFalse(first_names & second_names)

    def test_candidates_pagination_offset_beyond_total_is_empty(self):
        status, body = self.get("/api/catalog/candidates?limit=50&offset=2947")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 2947)
        self.assertEqual(body["items"], [])

    def test_candidates_search_returns_only_matches(self):
        status, body = self.get("/api/catalog/candidates?q=breach&limit=1000")
        self.assertEqual(status, 200)
        self.assertGreater(body["total"], 0)
        self.assertLessEqual(body["total"], 2947)
        for item in body["items"]:
            haystack = f"{item['name']} {item['module']} {item['summary']}".lower()
            self.assertIn("breach", haystack, item)

    def test_candidates_search_no_match_is_empty(self):
        status, body = self.get("/api/catalog/candidates?q=zzzznonexistente")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 0)
        self.assertEqual(body["items"], [])

    def test_candidates_filter_group_a_has_300(self):
        status, body = self.get("/api/catalog/candidates?group=A&limit=1000")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 300)
        self.assertEqual(len(body["items"]), 300)
        for item in body["items"]:
            self.assertEqual(item["group"], "A")

    def test_candidates_filter_group_invalid_is_400(self):
        status, body = self.get("/api/catalog/candidates?group=Z")
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_candidates_filter_priority_alta_is_consistent(self):
        status, body = self.get("/api/catalog/candidates?priority=alta&limit=1000")
        self.assertEqual(status, 200)
        self.assertGreater(body["total"], 0)
        self.assertLess(body["total"], 2947)
        for item in body["items"]:
            self.assertEqual(item["priority"], "alta")

    def test_candidates_filter_priority_invalid_is_400(self):
        status, body = self.get("/api/catalog/candidates?priority=inexistente")
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_candidates_filter_group_and_priority_combined(self):
        status, body = self.get(
            "/api/catalog/candidates?group=A&priority=alta&limit=1000"
        )
        self.assertEqual(status, 200)
        for item in body["items"]:
            self.assertEqual(item["group"], "A")
            self.assertEqual(item["priority"], "alta")

    def test_candidates_limit_invalid_is_400(self):
        status, body = self.get("/api/catalog/candidates?limit=abc")
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_candidates_detail_known_function(self):
        status, body = self.get(
            "/api/catalog/candidates/breach_username_check_local"
        )
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        function = body["function"]
        self.assertEqual(function["name"], "breach_username_check_local")
        self.assertEqual(function["module"], "osint_breaches_cand_a1")
        self.assertEqual(function["group"], "A")
        self.assertIn(function["priority"], PRIORITIES)
        self.assertTrue(function["summary"])
        self.assertIsInstance(function.get("docstring"), str)

    def test_candidates_detail_unknown_is_404(self):
        status, body = self.get("/api/catalog/candidates/funcao_que_nao_existe")
        self.assertEqual(status, 404)
        self.assertEqual(body.get("code"), "NOT_FOUND")

    # ------------------------------------------------------------ osint

    def test_osint_list_total_152(self):
        status, body = self.get("/api/catalog/osint?limit=1000")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["total"], 152)
        self.assertEqual(len(body["items"]), 152)
        for item in body["items"]:
            self.assertIn("name", item)
            self.assertIn("module", item)
            self.assertIn("summary", item)
            self.assertTrue(item["summary"])

    def test_osint_list_filter_by_module(self):
        # O filtro exige o caminho pontuado completo, igual ao campo
        # "module" devolvido pela lista (garbage_intel.modules.*).
        module = "garbage_intel.modules.osint_username"
        status, body = self.get(
            f"/api/catalog/osint?module={quote(module, safe='')}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 11)
        for item in body["items"]:
            self.assertEqual(item["module"], module)

    def test_osint_detail_known_function(self):
        status, body = self.get("/api/catalog/osint/profile_url")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        function = body["function"]
        self.assertEqual(function["name"], "profile_url")
        self.assertIn("osint_username", function["module"])

    def test_osint_detail_unknown_is_404(self):
        status, body = self.get("/api/catalog/osint/funcao_que_nao_existe")
        self.assertEqual(status, 404)
        self.assertEqual(body.get("code"), "NOT_FOUND")

    # ----------------------------------------------------------- sources

    def test_sources_list_default_is_286_ligadas(self):
        status, body = self.get("/api/catalog/sources?limit=1000")
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["total"], 286)
        self.assertEqual(len(body["items"]), 286)
        for item in body["items"]:
            self.assertIn("name", item)
            self.assertIn("area", item)
            self.assertIn("url", item)
            self.assertIn("needs_key", item)
            self.assertIn("status", item)
            self.assertEqual(item["status"], "ligada")
            self.assertTrue(item["url"].startswith("http"))

    def test_sources_list_status_mapeada_is_1(self):
        status, body = self.get("/api/catalog/sources?status=mapeada&limit=1000")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 1)
        self.assertEqual(len(body["items"]), 1)
        for item in body["items"]:
            self.assertEqual(item["status"], "mapeada")
        self.assertEqual(body["items"][0]["name"], "Relays públicos Nostr")

    def test_sources_list_status_todas_is_287(self):
        status, body = self.get("/api/catalog/sources?status=todas&limit=1000")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 287)
        self.assertEqual(len(body["items"]), 287)
        statuses = {item["status"] for item in body["items"]}
        self.assertEqual(statuses, {"ligada", "mapeada"})

    def test_sources_filter_by_area(self):
        # threat: 21 da primeira onda + 8 da segunda onda (GHSA,
        # Maltiverse, PhishStats, MalShare, Malware Traffic Analysis,
        # Mnemonic PassiveDNS, Hybrid Analysis, Koodous).
        status, body = self.get("/api/catalog/sources?area=threat&limit=1000")
        self.assertEqual(status, 200)
        self.assertEqual(body["total"], 29)
        for item in body["items"]:
            self.assertEqual(item["area"], "threat")

    def test_sources_status_invalid_is_400(self):
        status, body = self.get("/api/catalog/sources?status=inexistente")
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_sources_detail_known_source(self):
        # O detalhe busca pelo "name" de exibição da lista ("Serper.dev"),
        # não pela chave do registro ("serper").
        status, body = self.get(
            "/api/catalog/sources/" + quote("Serper.dev", safe="")
        )
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        source = body["source"]
        self.assertEqual(source["name"], "Serper.dev")
        self.assertEqual(source["area"], "search")
        self.assertEqual(source["url"], "https://serper.dev")
        self.assertTrue(source["needs_key"])
        self.assertEqual(source["status"], "ligada")

    def test_sources_detail_unknown_is_404(self):
        status, body = self.get("/api/catalog/sources/fonte_que_nao_existe")
        self.assertEqual(status, 404)
        self.assertEqual(body.get("code"), "NOT_FOUND")

    # ------------------------------------------------------------ telefone

    def test_phone_lookup_returns_full_hints(self):
        status, body = self.request(
            "POST", "/api/catalog/phone", {"number": "+55 11 98765-4321"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        phone = body["phone"]
        self.assertEqual(phone["e164"], "+5511987654321")
        # A base continua sendo o phone_owner_hints de antes.
        base = phone["base"]
        self.assertEqual(base["e164"], "+5511987654321")
        self.assertEqual(len(base["search_links"]), 9)
        self.assertEqual(len(base["messenger_links"]), 4)
        self.assertEqual(len(base["name_paths"]), 5)
        self.assertIn("LGPD", base["hard_limit"])
        self.assertTrue(base["company_lookup"]["applies"])
        # O agregado phone2_full_hints vem junto.
        self.assertEqual(phone["variants"]["digits"], "11987654321")
        self.assertEqual(phone["variants"]["national_formatted"], "(11) 98765-4321")
        self.assertEqual(len(phone["search"]["engines"]), 12)
        self.assertEqual(len(phone["search"]["dorks"]), 16)
        self.assertEqual(len(phone["search"]["images"]), 6)
        self.assertEqual(len(phone["search"]["code"]), 4)
        self.assertEqual(len(phone["reverse"]["links"]), 18)
        self.assertEqual(len(phone["reverse"]["spam"]), 5)
        self.assertTrue(phone["reverse"]["directory"])
        self.assertIn("whatsapp", phone["messaging"])
        self.assertIn("telegram", phone["messaging"])
        self.assertIn("procedures", phone["messaging"])
        self.assertIn("abr", phone["company"])
        self.assertTrue(phone["social"]["search_links"])
        self.assertTrue(phone["social"]["native_links"])
        self.assertIn("abr_consulta", phone["carrier"]["links"])
        # As 7 fontes de rede NÃO são executadas: só modelo + retorno.
        self.assertEqual(len(phone["network_sources"]), 7)
        for source in phone["network_sources"]:
            self.assertIn("url_template", source)
            self.assertIn("returns", source)
        self.assertEqual(len(phone["requires_input"]), 5)
        self.assertEqual(phone["counts"]["sources_total"], 178)
        self.assertEqual(phone["counts"]["offline_links"], 171)
        self.assertEqual(phone["counts"]["network_sources"], 7)
        self.assertIn("LGPD", phone["hard_limit"])

    def test_phone_lookup_osint_count_stays_152(self):
        # Ligar o phone2 na rota não registra funções novas no catálogo.
        status, body = self.get("/api/catalog/stats")
        self.assertEqual(status, 200)
        self.assertEqual(body["osint"], 152)

    def test_phone_lookup_missing_number_is_400(self):
        status, body = self.request("POST", "/api/catalog/phone", {})
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_phone_lookup_invalid_number_is_400(self):
        status, body = self.request(
            "POST", "/api/catalog/phone", {"number": "abc"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_phone_lookup_unknown_field_is_400(self):
        status, body = self.request(
            "POST",
            "/api/catalog/phone",
            {"number": "+55 11 98765-4321", "outro": 1},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")


if __name__ == "__main__":
    unittest.main()
