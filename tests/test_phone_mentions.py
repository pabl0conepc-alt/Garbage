"""Testes de phone_mentions (telefone -> busca por texto citado).

Sem rede ao vivo: as 4 funções de rede e os conectores de tópico são
mockados (monkeypatch nos atributos do módulo). Número fictício válido
usado em todos os testes: +55 21 99999-0000 (nunca o número real do
operador).
"""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from garbage_intel.api import create_server
from garbage_intel.errors import ValidationError
from garbage_intel.intel import Connector, Finding
from garbage_intel.modules import phone_mentions as pm
from garbage_intel.store import initialize
from garbage_intel.workspace import update_settings

NUMBER = "+55 21 99999-0000"
E164 = "+5521999990000"
QUOTED = '"(21) 99999-0000"'

EXPECTED_ORDER = [
    "qwant", "grep.app", "bluesky", "temphone",
    "brave-search", "crossref", "exa", "gdelt-news", "google-cse",
    "hackernews", "openalex", "tavily", "wikipedia",
]
KEYED_IDS = {"brave-search", "exa", "google-cse", "tavily"}


def _fake_connector(connector_id, *, requires_key=False, key_id="", run=None):
    return Connector(
        connector_id, connector_id, connector_id, ("topic",),
        run or (lambda context: []),
        network=True, requires_key=requires_key, key_id=key_id,
    )


def _all_fake_connectors(run=None):
    return [
        _fake_connector(
            connector_id,
            requires_key=connector_id in KEYED_IDS,
            key_id=connector_id if connector_id in KEYED_IDS else "",
            run=run,
        )
        for connector_id in pm.TOPIC_CONNECTOR_IDS
    ]


class PhoneMentionsTests(unittest.TestCase):
    def setUp(self):
        self.patches = [
            patch.object(pm, "phone2_qwant_search", return_value={"ok": True, "items": []}),
            patch.object(pm, "phone2_grep_app_search", return_value={"ok": True, "hits": []}),
            patch.object(pm, "phone2_bluesky_search", return_value={"ok": True, "posts": []}),
            patch.object(pm, "phone2_temphone_carrier", return_value={"ok": True, "carrier": None, "line_type": None, "country": None}),
            patch.object(pm, "connectors", return_value=_all_fake_connectors()),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def _by_id(self, result):
        return {source["id"]: source for source in result["sources"]}

    # ------------------------------------------------------------ validação

    def test_invalid_number_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            pm.phone_mentions("abc")
        with self.assertRaises(ValidationError):
            pm.phone_mentions("")

    def test_returns_e164_and_quoted(self):
        result = pm.phone_mentions(NUMBER)
        self.assertEqual(result["e164"], E164)
        self.assertEqual(result["quoted"], QUOTED)

    def test_source_order_is_the_13_expected(self):
        result = pm.phone_mentions(NUMBER)
        self.assertEqual(
            [source["id"] for source in result["sources"]], EXPECTED_ORDER
        )
        for source in result["sources"]:
            self.assertEqual(
                set(source), {"id", "name", "kind", "status", "items", "error"}
            )
            for item in source["items"]:
                self.assertEqual(set(item), {"title", "url", "snippet"})

    # ------------------------------------------------------------ 4 de rede

    def test_qwant_with_item_is_ok(self):
        with patch.object(
            pm, "phone2_qwant_search",
            return_value={"ok": True, "items": [
                {"title": "Contato", "url": "https://example.com/c", "snippet": "tel (21) 99999-0000"},
            ]},
        ):
            result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["qwant"]
        self.assertEqual(source["status"], "ok")
        self.assertEqual(source["kind"], "phone-network")
        self.assertEqual(source["items"][0]["title"], "Contato")
        self.assertEqual(source["items"][0]["url"], "https://example.com/c")

    def test_qwant_empty_is_empty(self):
        result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["qwant"]
        self.assertEqual(source["status"], "empty")
        self.assertEqual(source["items"], [])

    def test_grep_app_hit_builds_repo_path_title_and_search_url(self):
        with patch.object(
            pm, "phone2_grep_app_search",
            return_value={"ok": True, "hits": [
                {"repo": "user/repo", "path": "src/a.py", "snippet": "tel = 21999990000"},
            ]},
        ):
            result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["grep.app"]
        self.assertEqual(source["status"], "ok")
        self.assertEqual(source["items"][0]["title"], "user/repo/src/a.py")
        self.assertEqual(
            source["items"][0]["url"], "https://grep.app/search?q=21999990000"
        )
        self.assertEqual(source["items"][0]["snippet"], "tel = 21999990000")

    def test_bluesky_post_without_handle_has_empty_url(self):
        with patch.object(
            pm, "phone2_bluesky_search",
            return_value={"ok": True, "posts": [
                {"author_handle": "fulano.bsky.social", "author_name": "Fulano",
                 "text": "meu tel (21) 99999-0000", "created_at": "2026-01-01"},
                {"author_handle": "", "author_name": "",
                 "text": "só o número", "created_at": ""},
            ]},
        ):
            result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["bluesky"]
        self.assertEqual(source["status"], "ok")
        self.assertEqual(source["items"][0]["title"], "Fulano")
        self.assertEqual(
            source["items"][0]["url"], "https://bsky.app/profile/fulano.bsky.social"
        )
        self.assertEqual(source["items"][1]["url"], "")

    def test_temphone_ok_is_one_item_with_low_trust_note(self):
        with patch.object(
            pm, "phone2_temphone_carrier",
            return_value={"ok": True, "carrier": "Vivo", "line_type": "mobile",
                          "country": "Brasil", "trust": "low"},
        ):
            result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["temphone"]
        self.assertEqual(source["status"], "ok")
        self.assertEqual(len(source["items"]), 1)
        self.assertEqual(source["items"][0]["title"], "Vivo")
        self.assertEqual(source["items"][0]["url"], "")
        self.assertIn("validar com a ABR", source["items"][0]["snippet"])
        self.assertIn("mobile", source["items"][0]["snippet"])

    def test_network_errors_become_error_without_breaking_others(self):
        with (
            patch.object(pm, "phone2_grep_app_search",
                         return_value={"ok": False, "error": "HTTP 500"}),
            patch.object(pm, "phone2_bluesky_search",
                         return_value={"ok": False, "error": "rede fora"}),
            patch.object(pm, "phone2_temphone_carrier",
                         return_value={"ok": False, "error": "timeout"}),
            patch.object(pm, "phone2_qwant_search",
                         return_value={"ok": True, "items": [
                             {"title": "T", "url": "https://example.com", "snippet": "S"},
                         ]}),
        ):
            result = pm.phone_mentions(NUMBER)
        by_id = self._by_id(result)
        self.assertEqual(by_id["grep.app"]["status"], "error")
        self.assertEqual(by_id["grep.app"]["error"], "HTTP 500")
        self.assertEqual(by_id["bluesky"]["status"], "error")
        self.assertEqual(by_id["temphone"]["status"], "error")
        self.assertEqual(by_id["qwant"]["status"], "ok")
        self.assertEqual(by_id["wikipedia"]["status"], "empty")

    def test_network_function_raising_does_not_break_others(self):
        with patch.object(
            pm, "phone2_qwant_search", side_effect=RuntimeError("boom")
        ):
            result = pm.phone_mentions(NUMBER)
        by_id = self._by_id(result)
        self.assertEqual(by_id["qwant"]["status"], "error")
        self.assertIn("boom", by_id["qwant"]["error"])
        self.assertEqual(by_id["grep.app"]["status"], "empty")

    # ------------------------------------------------------------ tópico

    def test_keyed_connector_without_secret_is_key_missing_and_run_not_called(self):
        run = Mock(return_value=[])
        with patch.object(
            pm, "connectors",
            return_value=[_fake_connector(
                "brave-search", requires_key=True, key_id="brave", run=run
            )],
        ):
            result = pm.phone_mentions(NUMBER)  # sem database: sem segredo
        source = self._by_id(result)["brave-search"]
        self.assertEqual(source["status"], "key-missing")
        self.assertEqual(source["items"], [])
        run.assert_not_called()

    def test_keyed_connector_with_secret_runs(self):
        run = Mock(return_value=[])
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "intel.sqlite3")
            initialize(database)
            with (
                patch.object(pm, "_secret", return_value="chave-falsa"),
                patch.object(
                    pm, "connectors",
                    return_value=[_fake_connector(
                        "exa", requires_key=True, key_id="exa", run=run
                    )],
                ),
            ):
                result = pm.phone_mentions(NUMBER, database=database)
        self.assertEqual(self._by_id(result)["exa"]["status"], "empty")
        run.assert_called_once()
        context = run.call_args[0][0]
        self.assertEqual(context.query_type, "topic")
        self.assertEqual(context.query_value, QUOTED)
        self.assertEqual(context.api_key, "chave-falsa")

    def test_topic_connector_finding_becomes_item(self):
        finding = Finding(
            "news-article", "Matéria com o número",
            {"snippet": "trecho com o telefone", "url": "https://news.example.com/a"},
            "https://api.example.com/busca",
        )
        with patch.object(
            pm, "connectors",
            return_value=[_fake_connector(
                "gdelt-news", run=lambda context: [finding]
            )],
        ):
            result = pm.phone_mentions(NUMBER)
        source = self._by_id(result)["gdelt-news"]
        self.assertEqual(source["status"], "ok")
        self.assertEqual(source["kind"], "topic")
        self.assertEqual(source["items"][0]["title"], "Matéria com o número")
        self.assertEqual(source["items"][0]["url"], "https://api.example.com/busca")
        self.assertEqual(source["items"][0]["snippet"], "trecho com o telefone")

    def test_topic_connector_raising_is_error_only_for_it(self):
        def _boom(context):
            raise RuntimeError("fonte caiu")

        with patch.object(
            pm, "connectors",
            return_value=[
                _fake_connector("wikipedia", run=_boom),
                _fake_connector("hackernews", run=lambda context: []),
            ],
        ):
            result = pm.phone_mentions(NUMBER)
        by_id = self._by_id(result)
        self.assertEqual(by_id["wikipedia"]["status"], "error")
        self.assertIn("fonte caiu", by_id["wikipedia"]["error"])
        self.assertEqual(by_id["hackernews"]["status"], "empty")

    def test_network_disabled_marks_topic_connectors_without_running(self):
        run = Mock(return_value=[])
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "intel.sqlite3")
            initialize(database)
            update_settings(database, {"intel.allow_network": "false"})
            with patch.object(
                pm, "connectors",
                return_value=[_fake_connector("wikipedia", run=run)],
            ):
                result = pm.phone_mentions(NUMBER, database=database)
        source = self._by_id(result)["wikipedia"]
        self.assertEqual(source["status"], "network-disabled")
        run.assert_not_called()


class PhoneMentionsApiTests(unittest.TestCase):
    """POST /api/intel/phone-mentions no servidor local real."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "intel.sqlite3"
        initialize(self.database)
        self.server = create_server(self.database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.port = self.server.server_port
        self.patches = [
            patch.object(pm, "phone2_qwant_search", return_value={"ok": True, "items": [
                {"title": "Contato", "url": "https://example.com/c", "snippet": "tel"},
            ]}),
            patch.object(pm, "phone2_grep_app_search", return_value={"ok": True, "hits": []}),
            patch.object(pm, "phone2_bluesky_search", return_value={"ok": True, "posts": []}),
            patch.object(pm, "phone2_temphone_carrier", return_value={"ok": True, "carrier": "Vivo", "line_type": "mobile", "country": "Brasil"}),
            patch.object(pm, "connectors", return_value=_all_fake_connectors(
                run=lambda context: [Finding(
                    "encyclopedia-article", "Artigo",
                    {"snippet": "trecho"}, "https://pt.wikipedia.org/wiki/Artigo",
                )]
            )),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp_dir.cleanup()

    def request(self, method, path, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def test_post_returns_200_with_13_sources(self):
        status, body = self.request(
            "POST", "/api/intel/phone-mentions", {"number": NUMBER}
        )
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body["e164"], E164)
        self.assertEqual(body["quoted"], QUOTED)
        self.assertEqual(
            [source["id"] for source in body["sources"]], EXPECTED_ORDER
        )
        by_id = {source["id"]: source for source in body["sources"]}
        self.assertEqual(by_id["qwant"]["status"], "ok")
        self.assertEqual(by_id["qwant"]["items"][0]["title"], "Contato")
        self.assertEqual(by_id["temphone"]["status"], "ok")
        self.assertEqual(by_id["temphone"]["items"][0]["title"], "Vivo")
        # Sem chave no banco: os 4 com chave ficam key-missing sem rodar.
        for connector_id in KEYED_IDS:
            self.assertEqual(by_id[connector_id]["status"], "key-missing")
        # Sem chave, sem segredo: os demais devolvem o Finding mockado.
        self.assertEqual(by_id["wikipedia"]["status"], "ok")
        self.assertEqual(by_id["wikipedia"]["items"][0]["title"], "Artigo")

    def test_post_missing_number_is_400(self):
        status, body = self.request("POST", "/api/intel/phone-mentions", {})
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_post_invalid_number_is_400(self):
        status, body = self.request(
            "POST", "/api/intel/phone-mentions", {"number": "abc"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")

    def test_post_unknown_field_is_400(self):
        status, body = self.request(
            "POST", "/api/intel/phone-mentions", {"number": NUMBER, "outro": 1}
        )
        self.assertEqual(status, 400)
        self.assertEqual(body.get("code"), "VALIDATION_ERROR")


if __name__ == "__main__":
    unittest.main()
