"""Testes do módulo de mensageiros por telefone (grupo de telefone, parte 2).

Fixtures sintéticas em memória, sem rede ao vivo: as funções offline são
testadas com o ``FETCH`` do módulo trocado por um mock que explode se for
chamado, e a única função de rede (pré-visualização pública) recebe um
``FETCH`` mockado com HTML fixo.
"""

import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_messaging as messaging
from garbage_intel.net import FetchResult, NetworkError

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_MOBILE_DIGITS = "5511987654321"
BR_MOBILE_E164 = "+5511987654321"
US_NUMBER = "+1 212 555 0123"
US_DIGITS = "12125550123"
US_E164 = "+12125550123"

# Hosts esperados, montados por concatenação como no módulo.
_SCHEME = "https:" + "//"
_WA = "wa" + ".me"
_TG = "t" + ".me"
_SG = "signal" + ".me"
_API_WA = "api" + "." + "whatsapp" + ".com"

PREVIEW_HTML = (
    "<html><head>"
    '<meta property="og:title" content="Fulano de Tal">'
    '<meta property="og:description" content="Canal público de testes.">'
    "</head><body></body></html>"
)


def _fetch_result(html, status=200):
    return FetchResult(
        url="https://example.com/",
        final_url="https://example.com/",
        status=status,
        headers={},
        body=html.encode("utf-8"),
        sha256="0" * 64,
        address="203.0.113.1",
        elapsed_ms=1,
    )


class WhatsappLinksTests(unittest.TestCase):
    def test_api_send_com_so_digitos(self):
        links = messaging.phone2_whatsapp_links(BR_MOBILE)
        self.assertEqual(
            links["api_send"], _SCHEME + _API_WA + "/send?phone=" + BR_MOBILE_DIGITS
        )

    def test_wa_text_com_text_vazio(self):
        links = messaging.phone2_whatsapp_links(BR_MOBILE)
        self.assertEqual(
            links["wa_text"], _SCHEME + _WA + "/" + BR_MOBILE_DIGITS + "?text="
        )

    def test_wa_catalog_somente_business(self):
        links = messaging.phone2_whatsapp_links(BR_MOBILE)
        self.assertEqual(
            links["wa_catalog"], _SCHEME + _WA + "/c/" + BR_MOBILE_DIGITS
        )

    def test_notes_explica_username_e_message_nao_derivaveis(self):
        links = messaging.phone2_whatsapp_links(BR_MOBILE)
        self.assertIn("username", links["notes"])
        self.assertIn("message", links["notes"])
        self.assertIn("não", links["notes"].lower())

    def test_e164_incluido(self):
        links = messaging.phone2_whatsapp_links(BR_MOBILE)
        self.assertEqual(links["e164"], BR_MOBILE_E164)

    def test_numero_us(self):
        links = messaging.phone2_whatsapp_links(US_NUMBER)
        self.assertEqual(links["api_send"], _SCHEME + _API_WA + "/send?phone=" + US_DIGITS)
        self.assertEqual(links["wa_text"], _SCHEME + _WA + "/" + US_DIGITS + "?text=")

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_whatsapp_links("não é um telefone")


class TelegramLinksTests(unittest.TestCase):
    def test_public_preview_template_exige_username(self):
        links = messaging.phone2_telegram_links(BR_MOBILE)
        self.assertEqual(
            links["public_preview_template"], _SCHEME + _TG + "/s/<username>"
        )

    def test_resolve_template(self):
        links = messaging.phone2_telegram_links(BR_MOBILE)
        self.assertEqual(links["resolve_template"], "tg://resolve?domain=<username>")

    def test_number_link_e_o_pivo(self):
        links = messaging.phone2_telegram_links(BR_MOBILE)
        self.assertEqual(
            links["number_link"], _SCHEME + _TG + "/" + BR_MOBILE_DIGITS
        )

    def test_note_explica_pivo_pelo_numero(self):
        links = messaging.phone2_telegram_links(BR_MOBILE)
        self.assertIn("redireciona", links["note"].lower())
        self.assertIn("número", links["note"])

    def test_e164_incluido(self):
        self.assertEqual(
            messaging.phone2_telegram_links(BR_MOBILE)["e164"], BR_MOBILE_E164
        )

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_telegram_links("0800 123 4567")


class SignalLinksTests(unittest.TestCase):
    def test_app_scheme(self):
        links = messaging.phone2_signal_links(BR_MOBILE)
        self.assertEqual(
            links["app_scheme"], "sgnl://" + _SG + "/#p/" + BR_MOBILE_E164
        )

    def test_username_template_exige_username(self):
        links = messaging.phone2_signal_links(BR_MOBILE)
        self.assertEqual(
            links["username_template"], _SCHEME + _SG + "/#u/<username>"
        )

    def test_e164_incluido(self):
        self.assertEqual(
            messaging.phone2_signal_links(BR_MOBILE)["e164"], BR_MOBILE_E164
        )

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_signal_links("abc")


class ViberLinksTests(unittest.TestCase):
    def test_chat_com_e164_codificado(self):
        links = messaging.phone2_viber_links(BR_MOBILE)
        self.assertEqual(
            links["chat"], "viber://chat?number=%2B" + BR_MOBILE_DIGITS
        )

    def test_business_note_explica_limite(self):
        links = messaging.phone2_viber_links(BR_MOBILE)
        self.assertIn("Business", links["business_note"])
        self.assertIn("não", links["business_note"].lower())

    def test_e164_incluido(self):
        self.assertEqual(
            messaging.phone2_viber_links(BR_MOBILE)["e164"], BR_MOBILE_E164
        )

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_viber_links("")


class SmsLinksTests(unittest.TestCase):
    def test_sms_smsto_facetime(self):
        links = messaging.phone2_sms_links(BR_MOBILE)
        self.assertEqual(links["sms"], "sms:" + BR_MOBILE_E164)
        self.assertEqual(links["smsto"], "smsto:" + BR_MOBILE_E164)
        self.assertEqual(links["facetime"], "facetime:" + BR_MOBILE_E164)

    def test_notes_explica_limites(self):
        links = messaging.phone2_sms_links(BR_MOBILE)
        self.assertIn("iMessage", links["notes"])
        self.assertIn("não revela nome", links["notes"])

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_sms_links("123")


class MessagingProceduresTests(unittest.TestCase):
    EXPECTED_SERVICES = (
        "wechat", "line", "imo", "kakaotalk", "botim", "zalo", "messenger",
    )

    def test_sete_servicos(self):
        procedures = messaging.phone2_messaging_procedures(BR_MOBILE)
        self.assertEqual(set(procedures), set(self.EXPECTED_SERVICES))

    def test_cada_servico_tem_steps_numerados_e_requires_account(self):
        procedures = messaging.phone2_messaging_procedures(BR_MOBILE)
        for service in self.EXPECTED_SERVICES:
            with self.subTest(service=service):
                entry = procedures[service]
                self.assertIsInstance(entry["steps"], list)
                self.assertGreaterEqual(len(entry["steps"]), 3)
                for index, step in enumerate(entry["steps"], start=1):
                    self.assertIsInstance(step, str)
                    self.assertTrue(step.startswith(f"{index}. "), step)
                self.assertIs(entry["requires_account"], True)
                self.assertIsInstance(entry["note"], str)
                self.assertTrue(entry["note"])

    def test_steps_mencionam_o_numero_ou_a_busca_por_telefone(self):
        procedures = messaging.phone2_messaging_procedures(BR_MOBILE)
        for service in ("wechat", "line", "imo", "kakaotalk", "botim", "zalo"):
            with self.subTest(service=service):
                joined = " ".join(procedures[service]["steps"]).lower()
                self.assertIn("número", joined)

    def test_messenger_explica_que_nao_ha_busca_por_telefone(self):
        entry = messaging.phone2_messaging_procedures(BR_MOBILE)["messenger"]
        joined = (" ".join(entry["steps"]) + " " + entry["note"]).lower()
        self.assertIn("facebook", joined)

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            messaging.phone2_messaging_procedures("não é um telefone")


class TelegramPublicPreviewTests(unittest.TestCase):
    def setUp(self):
        self.old_fetch = messaging.FETCH

    def tearDown(self):
        messaging.FETCH = self.old_fetch

    def test_parseia_og_title_e_og_description(self):
        fetch = Mock(return_value=_fetch_result(PREVIEW_HTML))
        messaging.FETCH = fetch
        result = messaging.phone2_telegram_public_preview("fulano123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["username"], "fulano123")
        self.assertEqual(result["title"], "Fulano de Tal")
        self.assertEqual(result["description"], "Canal público de testes.")

    def test_chama_a_pagina_publica_de_pre_visualizacao(self):
        fetch = Mock(return_value=_fetch_result(PREVIEW_HTML))
        messaging.FETCH = fetch
        messaging.phone2_telegram_public_preview("fulano123")
        called_url = fetch.call_args.args[0]
        self.assertEqual(called_url, _SCHEME + _TG + "/s/fulano123")

    def test_username_com_arroba_e_aceito(self):
        fetch = Mock(return_value=_fetch_result(PREVIEW_HTML))
        messaging.FETCH = fetch
        result = messaging.phone2_telegram_public_preview("@fulano123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["username"], "fulano123")

    def test_sem_meta_tags_devolve_titulo_e_descricao_vazios(self):
        fetch = Mock(return_value=_fetch_result("<html><body>sem metas</body></html>"))
        messaging.FETCH = fetch
        result = messaging.phone2_telegram_public_preview("fulano123")
        self.assertTrue(result["ok"])
        self.assertEqual(result["title"], "")
        self.assertEqual(result["description"], "")

    def test_erro_de_rede_vira_envelope_sem_excecao(self):
        fetch = Mock(side_effect=NetworkError("falha de rede"))
        messaging.FETCH = fetch
        result = messaging.phone2_telegram_public_preview("fulano123")
        self.assertFalse(result["ok"])
        self.assertIn("error", result)
        self.assertIn("falha de rede", result["error"])

    def test_http_404_vira_envelope_sem_excecao(self):
        fetch = Mock(return_value=_fetch_result("não achado", status=404))
        messaging.FETCH = fetch
        result = messaging.phone2_telegram_public_preview("fulano123")
        self.assertFalse(result["ok"])
        self.assertIn("404", result["error"])

    def test_username_vazio_vira_envelope_sem_rede(self):
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        messaging.FETCH = exploding
        for empty in ("", "   ", "@"):
            with self.subTest(empty=empty):
                result = messaging.phone2_telegram_public_preview(empty)
                self.assertFalse(result["ok"])
                self.assertIn("error", result)
        exploding.assert_not_called()

    def test_username_invalido_levanta_erro(self):
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        messaging.FETCH = exploding
        for bad in ("abc", "a" * 33, "usuário", "user name", "fulano!"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    messaging.phone2_telegram_public_preview(bad)
        exploding.assert_not_called()


class InvalidNumberTests(unittest.TestCase):
    def test_todas_as_funcoes_offline_rejeitam_numero_invalido(self):
        offline = (
            messaging.phone2_whatsapp_links,
            messaging.phone2_telegram_links,
            messaging.phone2_signal_links,
            messaging.phone2_viber_links,
            messaging.phone2_sms_links,
            messaging.phone2_messaging_procedures,
        )
        for func in offline:
            with self.subTest(func=func.__name__):
                with self.assertRaises(ValidationError):
                    func("não é um telefone")


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(messaging.FETCH, net.fetch)

    def test_nenhuma_funcao_offline_usa_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = messaging.FETCH
        messaging.FETCH = exploding
        try:
            messaging.phone2_whatsapp_links(BR_MOBILE)
            messaging.phone2_telegram_links(BR_MOBILE)
            messaging.phone2_signal_links(BR_MOBILE)
            messaging.phone2_viber_links(BR_MOBILE)
            messaging.phone2_sms_links(BR_MOBILE)
            messaging.phone2_messaging_procedures(BR_MOBILE)
        finally:
            messaging.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        source = open(messaging.__file__, encoding="utf-8").read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
