"""Testes do lote A01 (grupo A): e-mail e breaches — candidatas.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede: o
``FETCH`` dos módulos é substituído por um fake que devolve respostas
gravadas (DoH, RDAP, Gravatar e redirects de encurtador).
"""

import hashlib
import json
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_breaches_cand_a1 as br
from garbage_intel.modules import osint_email_cand_a1 as mail
from garbage_intel.net import FetchResult


def result(url, payload, status=200, final_url=None):
    """Monta um FetchResult sintético a partir de dict/str/bytes."""
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return FetchResult(
        url=url,
        final_url=final_url or url,
        status=status,
        headers={},
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        address="93.184.216.34",
        elapsed_ms=1,
    )


class FakeWeb:
    """Devolve respostas gravadas por prefixo de URL e registra chamadas."""

    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        for prefix, response in self.routes:
            if url.startswith(prefix):
                if isinstance(response, FetchResult):
                    return response
                return result(url, response)
        return result(url, {}, status=404)


def doh_mx(answers):
    return {"Status": 0, "Answer": [{"name": "x", "type": 15, "TTL": 300, "data": data} for data in answers]}


def set_fetch(module, fake):
    module.FETCH = fake
    return fake


class EmailLocalTest(unittest.TestCase):
    def test_local_part_analysis(self):
        out = mail.email_local_part_analysis("Joao.Silva1990+news@gmail.com")
        self.assertEqual(out["tokens"], ["joao", "silva1990"])
        self.assertEqual(out["year"], 1990)
        self.assertTrue(out["has_digits"])
        self.assertEqual(out["tag"], "news")
        self.assertEqual(out["pattern"], "com_tag")

    def test_local_part_analysis_invalid(self):
        with self.assertRaises(ValidationError):
            mail.email_local_part_analysis("sem-arroba")

    def test_provider_classify(self):
        self.assertEqual(mail.email_provider_classify("a@gmail.com")["provider"], "Gmail")
        self.assertEqual(mail.email_provider_classify("a@gmail.com")["category"], "gratuito")
        self.assertEqual(mail.email_provider_classify("a@usp.br")["category"], "corporativo")
        self.assertEqual(mail.email_provider_classify("a@aluno.universidade.edu.br")["category"], "educacional")
        self.assertEqual(mail.email_provider_classify("a@orgao.gov.br")["category"], "governamental")

    def test_provider_country(self):
        self.assertEqual(mail.email_provider_country("a@empresa.com.br")["country_code"], "BR")
        self.assertEqual(mail.email_provider_country("a@gmail.com")["country_code"], "US")
        self.assertEqual(mail.email_provider_country("a@empresa.xyz")["country"], "desconhecido")

    def test_role_account_detect(self):
        out = mail.email_role_account_detect("suporte@empresa.com")
        self.assertTrue(out["is_role"])
        self.assertEqual(out["role"], "suporte")
        self.assertFalse(mail.email_role_account_detect("joao@empresa.com")["is_role"])

    def test_plus_address(self):
        parsed = mail.email_plus_address_parse("joao+promo@gmail.com")
        self.assertEqual(parsed["tag"], "promo")
        self.assertEqual(parsed["base"], "joao@gmail.com")
        self.assertEqual(mail.email_plus_address_strip("joao+promo@gmail.com"), "joao@gmail.com")
        self.assertIsNone(mail.email_plus_address_parse("joao@gmail.com")["tag"])

    def test_dots_variants(self):
        variants = mail.email_dots_variants("ab@gmail.com")
        self.assertIn("a.b@gmail.com", variants)
        self.assertIn("ab@gmail.com", variants)
        self.assertLessEqual(len(variants), 128)
        with self.assertRaises(ValidationError):
            mail.email_dots_variants("invalido")

    def test_gmail_normalize(self):
        self.assertEqual(mail.email_gmail_normalize("Joao.Silva+tag@googlemail.com"), "joaosilva@gmail.com")
        self.assertEqual(mail.email_gmail_normalize("joao+tag@empresa.com"), "joao@empresa.com")

    def test_domain_typo_detect(self):
        out = mail.email_domain_typo_detect("a@gmial.com")
        self.assertTrue(out["is_typo"])
        self.assertEqual(out["suggestion"], "gmail.com")
        self.assertFalse(mail.email_domain_typo_detect("a@gmail.com")["is_typo"])
        self.assertFalse(mail.email_domain_typo_detect("a@empresa.com")["is_typo"])

    def test_domain_reputation_local(self):
        rep = {"spam.com": "ruim", "bom.com": 90, "meio.com": 50}
        self.assertEqual(mail.email_domain_reputation_local("a@spam.com", rep)["reputation"], "ruim")
        self.assertEqual(mail.email_domain_reputation_local("a@bom.com", rep)["reputation"], "boa")
        self.assertEqual(mail.email_domain_reputation_local("a@meio.com", rep)["reputation"], "neutra")
        self.assertEqual(mail.email_domain_reputation_local("a@outro.com", rep)["reputation"], "desconhecida")
        self.assertEqual(mail.email_domain_reputation_local("a@outro.com")["reputation"], "desconhecida")

    def test_addresses_extract(self):
        text = "Fale com Joao <joao@exemplo.com> ou joao@exemplo.com e maria@outro.org."
        self.assertEqual(mail.email_addresses_extract(text), ["joao@exemplo.com", "maria@outro.org"])
        self.assertEqual(mail.email_addresses_extract("nada aqui"), [])
        with self.assertRaises(ValidationError):
            mail.email_addresses_extract(42)

    def test_obfuscation_detect_and_deobfuscate(self):
        text = "meu email é joao [at] exemplo [dot] com e maria (arroba) outro ponto br"
        detected = mail.email_obfuscation_detect(text)
        self.assertTrue(detected["found"])
        self.assertIn("[at]", detected["patterns"])
        clean = mail.email_deobfuscate("joao [at] exemplo [dot] com")
        self.assertEqual(clean, "joao@exemplo.com")
        self.assertFalse(mail.email_obfuscation_detect("joao@exemplo.com")["found"])

    def test_alias_candidates(self):
        aliases = mail.email_alias_candidates("empresa.com")
        self.assertIn("contato@empresa.com", aliases)
        self.assertIn("admin@empresa.com", aliases)
        with self.assertRaises(ValidationError):
            mail.email_alias_candidates("invalido")

    def test_department_guess(self):
        self.assertEqual(mail.email_department_guess("rh@empresa.com")["department"], "Recursos Humanos")
        self.assertEqual(mail.email_department_guess("financeiro@empresa.com")["department"], "Financeiro")
        self.assertIsNone(mail.email_department_guess("joao@empresa.com")["department"])


class EmailHeadersTest(unittest.TestCase):
    AUTH = "mx.exemplo.com; spf=pass smtp.mailfrom=exemplo.com; dkim=pass header.d=exemplo.com; dmarc=pass"
    RECEIVED = (
        "from mail.exemplo.com (mail.exemplo.com [203.0.113.10]) "
        "by mx.destino.com with ESMTP id abc123 for <joao@destino.com>; "
        "Mon, 1 Dec 2026 10:00:00 -0300"
    )

    def test_auth_results_parse(self):
        out = mail.email_header_auth_results_parse(self.AUTH)
        self.assertEqual(out["spf"], "pass")
        self.assertEqual(out["dkim"], "pass")
        self.assertEqual(out["dmarc"], "pass")
        with self.assertRaises(ValidationError):
            mail.email_header_auth_results_parse("")

    def test_received_hop_parse(self):
        out = mail.email_received_hop_parse(self.RECEIVED)
        self.assertEqual(out["ip"], "203.0.113.10")
        self.assertEqual(out["by"], "mx.destino.com")
        self.assertEqual(out["for"], "joao@destino.com")
        self.assertEqual(out["date_iso"], "2026-12-01T10:00:00-03:00")

    def test_client_fingerprint(self):
        headers = {"X-Mailer": "Microsoft Outlook 16.0", "User-Agent": "Mozilla/5.0"}
        self.assertEqual(mail.email_header_client_fingerprint(headers)["client"], "Microsoft Outlook")
        self.assertEqual(mail.email_header_client_fingerprint({})["client"], "desconhecido")

    def test_timezone_infer(self):
        headers = {"Received": [self.RECEIVED, self.RECEIVED], "Date": "Mon, 1 Dec 2026 10:00:00 -0300"}
        out = mail.email_header_timezone_infer(headers)
        self.assertEqual(out["offset"], "-0300")
        self.assertEqual(out["count"], 3)
        self.assertEqual(mail.email_header_timezone_infer({})["timezone"], "desconhecido")

    def test_delay_anomaly(self):
        hops = [
            "from a (a [10.0.0.1]) by b; Mon, 1 Dec 2026 10:00:00 +0000",
            "from b (b [10.0.0.2]) by c; Mon, 1 Dec 2026 10:05:00 +0000",
            "from c (c [10.0.0.3]) by d; Tue, 2 Dec 2026 10:05:00 +0000",
        ]
        out = mail.email_header_delay_anomaly(hops)
        self.assertEqual(len(out["delays"]), 2)
        self.assertEqual(len(out["anomalies"]), 1)
        self.assertEqual(out["max_delay_seconds"], 86400)
        with self.assertRaises(ValidationError):
            mail.email_header_delay_anomaly("nao-lista")

    def test_header_ip_extract(self):
        ips = mail.email_header_ip_extract({"Received": [self.RECEIVED, "from x ([2001:db8::1]) by y; Mon, 1 Dec 2026 10:00:00 +0000"]})
        self.assertIn("203.0.113.10", ips)
        self.assertIn("2001:db8::1", ips)

    def test_spoof_signals(self):
        headers = {"From": "Joao <joao@exemplo.com>", "Return-Path": "<outro@falso.com>", "Reply-To": "joao@exemplo.com"}
        out = mail.email_header_spoof_signals(headers)
        self.assertIn("from_diferente_de_return_path", out["signals"])
        self.assertIn("return_path_diferente_de_reply_to", out["signals"])
        self.assertEqual(out["spoof_score"], 2)
        clean = {"From": "joao@exemplo.com", "Return-Path": "<joao@exemplo.com>"}
        self.assertEqual(mail.email_header_spoof_signals(clean)["spoof_score"], 0)

    def test_header_date_validate(self):
        self.assertTrue(mail.email_header_date_validate({"Date": "Mon, 1 Dec 2026 10:00:00 -0300"})["valid"])
        future = {"Date": "Mon, 1 Dec 2030 10:00:00 -0300"}
        out = mail.email_header_date_validate(future)
        self.assertTrue(out["is_future"])
        self.assertFalse(out["valid"])
        self.assertFalse(mail.email_header_date_validate({})["present"])

    def test_thread_reconstruct(self):
        messages = [
            {"message_id": "<a@x>", "references": []},
            {"message_id": "<b@x>", "in_reply_to": "<a@x>"},
            {"message_id": "<c@x>", "in_reply_to": "<b@x>"},
            {"message_id": "<d@x>", "in_reply_to": "<ausente@x>"},
        ]
        out = mail.email_thread_reconstruct(messages)
        self.assertEqual(out["thread_count"], 2)
        self.assertIn("<d@x>", out["orphans"])
        with self.assertRaises(ValidationError):
            mail.email_thread_reconstruct("nao-lista")

    def test_message_id_parse(self):
        out = mail.email_message_id_parse("<abc123@exemplo.com>")
        self.assertEqual(out["domain"], "exemplo.com")
        self.assertEqual(out["local"], "abc123")
        self.assertIsNone(mail.email_message_id_parse("sem-arroba")["domain"])
        with self.assertRaises(ValidationError):
            mail.email_message_id_parse("")

    def test_attachment_risk_notes(self):
        notes = mail.email_attachment_risk_notes([{"filename": "nota.pdf.exe"}, "foto.jpg", {"filename": "planilha.xlsm"}])
        self.assertEqual(notes[0]["risk"], "alto")
        self.assertIn("dupla_extensao", notes[0]["reasons"])
        self.assertEqual(notes[1]["risk"], "baixo")
        self.assertEqual(notes[2]["risk"], "medio")
        with self.assertRaises(ValidationError):
            mail.email_attachment_risk_notes("nao-lista")

    def test_list_unsubscribe_parse(self):
        out = mail.email_list_unsubscribe_parse("<mailto:sair@exemplo.com>, <https://exemplo.com/sair>")
        self.assertIn("mailto", out["methods"])
        self.assertIn("http", out["methods"])
        self.assertTrue(out["has_unsubscribe"])
        self.assertFalse(mail.email_list_unsubscribe_parse("nada")["has_unsubscribe"])

    def test_dkim_selector_extract(self):
        out = mail.email_dkim_selector_extract("v=1; a=rsa-sha256; d=exemplo.com; s=sel2024; c=relaxed/simple")
        self.assertEqual(out["selector"], "sel2024")
        self.assertEqual(out["domain"], "exemplo.com")
        self.assertIsNone(mail.email_dkim_selector_extract("v=1; d=exemplo.com")["selector"])

    def test_x_originating_ip(self):
        self.assertEqual(mail.email_x_originating_ip({"X-Originating-IP": "[203.0.113.5]"})["ip"], "203.0.113.5")
        self.assertFalse(mail.email_x_originating_ip({})["present"])
        self.assertIsNone(mail.email_x_originating_ip({"X-Originating-IP": "invalido"})["ip"])

    def test_user_agent_parse(self):
        out = mail.email_user_agent_parse({"User-Agent": "Mozilla Thunderbird 115.0"})
        self.assertEqual(out["client"], "Mozilla Thunderbird")
        self.assertEqual(out["version"], "115.0")

    def test_subject_decode(self):
        self.assertEqual(mail.email_header_subject_decode("=?UTF-8?B?T2zDoQ==?="), "Olá")
        self.assertEqual(mail.email_header_subject_decode("Assunto simples"), "Assunto simples")

    def test_body_encoding_detect(self):
        self.assertEqual(mail.email_body_encoding_detect("texto simples")["charset"], "ascii")
        self.assertEqual(mail.email_body_encoding_detect("Olá, tudo bem?")["charset"], "utf-8")
        self.assertEqual(mail.email_body_encoding_detect("aGVsbG8gd29ybGQh")["encoding"], "base64")
        self.assertEqual(mail.email_body_encoding_detect("caf=E9")["encoding"], "quoted-printable")
        with self.assertRaises(ValidationError):
            mail.email_body_encoding_detect(123)

    def test_header_missing_check(self):
        out = mail.email_header_missing_check({"From": "a@b.com", "Date": "Mon, 1 Dec 2026 10:00:00 +0000"})
        self.assertIn("message-id", out["missing"])
        self.assertIn("from", out["present"])

    def test_sender_domain_match(self):
        headers = {"From": "joao@exemplo.com", "Message-ID": "<abc@exemplo.com>"}
        self.assertTrue(mail.email_sender_domain_match(headers)["match"])
        headers["Message-ID"] = "<abc@outro.com>"
        self.assertFalse(mail.email_sender_domain_match(headers)["match"])

    def test_return_path_parse(self):
        out = mail.email_return_path_parse("<bounce@exemplo.com>")
        self.assertEqual(out["address"], "bounce@exemplo.com")
        self.assertTrue(out["valid"])
        self.assertFalse(mail.email_return_path_parse("<>")["valid"])
        self.assertFalse(mail.email_return_path_parse("nao-email")["valid"])

    def test_auth_statuses(self):
        self.assertEqual(mail.email_received_spf_status(self.AUTH)["result"], "pass")
        self.assertEqual(mail.email_auth_dmarc_status(self.AUTH)["result"], "pass")
        self.assertEqual(mail.email_auth_dkim_status(self.AUTH)["result"], "pass")
        self.assertIsNone(mail.email_received_spf_status("mx; dkim=pass")["result"])

    def test_header_order_fingerprint(self):
        headers = {"From": "a@b.com", "Date": "x", "Subject": "y"}
        out = mail.email_header_order_fingerprint(headers)
        self.assertEqual(out["order"], ["from", "date", "subject"])
        self.assertEqual(len(out["fingerprint"]), 64)
        self.assertEqual(out["fingerprint"], mail.email_header_order_fingerprint(headers)["fingerprint"])

    def test_text_plain_extract(self):
        raw = (
            "From: a@b.com\r\nContent-Type: multipart/alternative; boundary=BB\r\n\r\n"
            "--BB\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOlá mundo\r\n"
            "--BB\r\nContent-Type: text/html\r\n\r\n<p>Olá</p>\r\n--BB--\r\n"
        )
        self.assertIn("Olá mundo", mail.email_text_plain_extract(raw.encode("utf-8")))
        self.assertEqual(mail.email_text_plain_extract("corpo simples"), "corpo simples")

    def test_language_guess(self):
        out = mail.email_language_guess("Olá, você está bem? Para que possamos falar sobre o seu caso, por favor responda.")
        self.assertEqual(out["language"], "pt")
        self.assertEqual(mail.email_language_guess("the quick brown fox")["language"], "en")
        with self.assertRaises(ValidationError):
            mail.email_language_guess("")

    def test_signature_extract(self):
        body = "Olá, segue o relatório.\n\n-- \nJoão Silva\nAnalista de Segurança\njoao@exemplo.com"
        out = mail.email_signature_extract(body)
        self.assertTrue(out["found"])
        self.assertIn("João Silva", out["signature"])
        self.assertFalse(mail.email_signature_extract("Só uma linha de texto.")["found"])

    def test_quoted_text_strip(self):
        body = "Resposta nova.\n\nOn Mon, 1 Dec 2026, João wrote:\n> texto antigo\n> mais antigo"
        self.assertEqual(mail.email_quoted_text_strip(body).strip(), "Resposta nova.")
        self.assertNotIn("texto antigo", mail.email_quoted_text_strip("> citado\nnovo"))

    def test_forward_chain_detect(self):
        out = mail.email_forward_chain_detect("veja abaixo", subject="Fw: relatório mensal")
        self.assertTrue(out["is_forward"])
        self.assertIn("fw:", out["markers"])
        self.assertFalse(mail.email_forward_chain_detect("mensagem normal")["is_forward"])
        out2 = mail.email_forward_chain_detect("---------- Mensagem encaminhada ----------\nconteúdo")
        self.assertTrue(out2["is_forward"])


class EmailHtmlTest(unittest.TestCase):
    def test_addresses_from_html(self):
        html = '<a href="mailto:joao@exemplo.com">contato</a> ou maria@outro.org no texto.'
        self.assertEqual(mail.email_addresses_from_html(html), ["joao@exemplo.com", "maria@outro.org"])

    def test_html_links_extract(self):
        html = '<a href="https://exemplo.com/a">A</a> <a href="https://exemplo.com/a">A</a> <a href="/relativo">B</a>'
        self.assertEqual(mail.email_html_links_extract(html), ["https://exemplo.com/a", "/relativo"])

    def test_tracking_pixel_detect(self):
        html = '<img src="https://track.exemplo.com/pixel.gif" width="1" height="1"><img src="https://exemplo.com/foto.jpg" width="200" height="100">'
        out = mail.email_tracking_pixel_detect(html)
        self.assertTrue(out["found"])
        self.assertEqual(out["pixels"], ["https://track.exemplo.com/pixel.gif"])
        self.assertFalse(mail.email_tracking_pixel_detect("<p>sem imagens</p>")["found"])


class EmailNetworkTest(unittest.TestCase):
    def setUp(self):
        self._old = mail.FETCH

    def tearDown(self):
        mail.FETCH = self._old

    def test_mx_provider_identify(self):
        fake = FakeWeb([("https://cloudflare-dns.com/dns-query", doh_mx(["10 alt1.aspmx.l.google.com.", "20 alt2.aspmx.l.google.com."]))])
        set_fetch(mail, fake)
        out = mail.email_domain_mx_provider_identify("empresa.com")
        self.assertEqual(out["provider"], "Google Workspace / Gmail")
        self.assertEqual(out["mx_records"][0]["exchange"], "alt1.aspmx.l.google.com")
        self.assertEqual(out["mx_records"][0]["preference"], 10)
        fake2 = FakeWeb([("https://cloudflare-dns.com/dns-query", {"Status": 0})])
        set_fetch(mail, fake2)
        self.assertEqual(mail.email_domain_mx_provider_identify("semmx.com")["provider"], "desconhecido")

    def test_free_provider_check(self):
        self.assertTrue(mail.email_domain_free_provider_check("a@gmail.com")["is_free"])
        self.assertFalse(mail.email_domain_free_provider_check("empresa.com")["is_free"])

    def test_breach_reuse_risk(self):
        corpus = [{"email": "joao@exemplo.com"}, {"email": "joao@exemplo.com"}, "outro@x.com:senha"]
        out = mail.email_breach_reuse_risk("joao@exemplo.com", corpus)
        self.assertEqual(out["occurrences"], 2)
        self.assertEqual(out["risk"], "alto")
        self.assertEqual(mail.email_breach_reuse_risk("ninguem@exemplo.com", corpus)["risk"], "baixo")
        with self.assertRaises(ValidationError):
            mail.email_breach_reuse_risk("joao@exemplo.com", "nao-lista")

    def test_username_overlap_score(self):
        out = mail.email_username_overlap_score("joao.silva@exemplo.com", ["joaosilva", "maria", "joao_silva"])
        self.assertIn(out["best_username"], ("joaosilva", "joao_silva"))
        self.assertEqual(out["best_score"], 1.0)
        self.assertEqual(mail.email_username_overlap_score("joao@exemplo.com", [])["best_score"], 0.0)

    def test_creation_hint(self):
        out = mail.email_creation_hint_from_username("joao1990@exemplo.com")
        self.assertEqual(out["year"], 1990)
        self.assertEqual(out["era"], "antiga")
        self.assertIn("ano_1990", out["hints"])
        self.assertEqual(mail.email_creation_hint_from_username("ana@exemplo.com")["era"], "recente")

    def test_gravatar_avatar_check(self):
        digest = hashlib.md5(b"joao@exemplo.com").hexdigest()
        fake = FakeWeb([("https://www.gravatar.com/avatar/", result("https://www.gravatar.com/avatar/x", b"\x89PNG", status=200))])
        set_fetch(mail, fake)
        out = mail.email_gravatar_avatar_check("joao@exemplo.com")
        self.assertTrue(out["exists"])
        self.assertEqual(out["hash"], digest)
        fake404 = FakeWeb([("https://www.gravatar.com/avatar/", result("https://www.gravatar.com/avatar/x", b"", status=404))])
        set_fetch(mail, fake404)
        self.assertFalse(mail.email_gravatar_avatar_check("joao@exemplo.com")["exists"])

    def test_search_urls(self):
        urls = mail.email_search_urls("joao@exemplo.com")
        self.assertIn("google", urls)
        self.assertIn("joao%40exemplo.com", urls["google"])
        self.assertIn("pastes", urls)

    def test_bounce_risk_signals(self):
        fake = FakeWeb([("https://cloudflare-dns.com/dns-query", doh_mx(["10 mx.exemplo.com."]))])
        set_fetch(mail, fake)
        out = mail.email_bounce_risk_signals("joao@exemplo.com")
        self.assertEqual(out["risk"], "baixo")
        self.assertTrue(out["mx_found"])
        out2 = mail.email_bounce_risk_signals("joao@mailinator.com")
        self.assertEqual(out2["risk"], "alto")
        self.assertIn("dominio_descartavel", out2["signals"])
        fake_empty = FakeWeb([("https://cloudflare-dns.com/dns-query", {"Status": 0})])
        set_fetch(mail, fake_empty)
        out3 = mail.email_bounce_risk_signals("joao@semmx.com")
        self.assertFalse(out3["mx_found"])
        self.assertIn("sem_registro_mx", out3["signals"])

    def test_domain_age_band(self):
        created = "2010-05-01T00:00:00Z"
        fake = FakeWeb([("https://rdap.org/domain/", {"events": [{"eventAction": "registration", "eventDate": created}]})])
        set_fetch(mail, fake)
        out = mail.email_domain_age_band("exemplo.com")
        self.assertEqual(out["band"], "antigo")
        self.assertEqual(out["created"], "2010-05-01")
        self.assertGreater(out["age_days"], 5 * 365)
        fake_none = FakeWeb([("https://rdap.org/domain/", {"events": []})])
        set_fetch(mail, fake_none)
        self.assertEqual(mail.email_domain_age_band("novo.com")["band"], "desconhecida")
        with self.assertRaises(ValidationError):
            mail.email_domain_age_band("invalido")

    def test_url_shortener_expand(self):
        final = "https://exemplo.com/destino"
        fake = FakeWeb([("https://bit.ly/", result("https://bit.ly/abc", b"", status=200, final_url=final))])
        set_fetch(mail, fake)
        out = mail.email_url_shortener_expand(["https://bit.ly/abc", "https://exemplo.com/direto"])
        self.assertTrue(out[0]["expanded"])
        self.assertEqual(out[0]["final_url"], final)
        self.assertFalse(out[1]["expanded"])
        self.assertEqual(out[1]["status"], None)
        with self.assertRaises(ValidationError):
            mail.email_url_shortener_expand(42)


class BreachesLocalTest(unittest.TestCase):
    CORPUS = [
        {"username": "joao_silva", "email": "joao@exemplo.com", "source": "vazamento-a"},
        {"email": "maria@exemplo.com", "source": "vazamento-b"},
        {"username": "ana", "phone": "+55 (21) 99999-1111", "source": "vazamento-c"},
    ]

    def test_username_check_local(self):
        out = br.breach_username_check_local("joao_silva", self.CORPUS)
        self.assertTrue(out["found"])
        self.assertEqual(len(out["entries"]), 1)
        self.assertEqual(out["entries"][0]["source"], "vazamento-a")

    def test_username_check_local_by_email_local_part(self):
        out = br.breach_username_check_local("maria", self.CORPUS)
        self.assertTrue(out["found"])
        self.assertEqual(out["entries"][0]["source"], "vazamento-b")

    def test_username_check_local_not_found(self):
        out = br.breach_username_check_local("ninguem", self.CORPUS)
        self.assertFalse(out["found"])
        self.assertEqual(out["entries"], [])

    def test_username_check_local_invalid(self):
        with self.assertRaises(ValidationError):
            br.breach_username_check_local("usuário inválido!", self.CORPUS)
        with self.assertRaises(ValidationError):
            br.breach_username_check_local("joao", "nao-lista")

    def test_phone_check_local(self):
        out = br.breach_phone_check_local("(21) 99999-1111", self.CORPUS)
        self.assertTrue(out["found"])
        self.assertEqual(out["entries"][0]["source"], "vazamento-c")

    def test_phone_check_local_with_ddi(self):
        out = br.breach_phone_check_local("+55 21 99999-1111", self.CORPUS)
        self.assertTrue(out["found"])

    def test_phone_check_local_not_found(self):
        self.assertFalse(br.breach_phone_check_local("21988887777", self.CORPUS)["found"])

    def test_phone_check_local_invalid(self):
        with self.assertRaises(ValidationError):
            br.breach_phone_check_local("123", self.CORPUS)
        with self.assertRaises(ValidationError):
            br.breach_phone_check_local("", self.CORPUS)


if __name__ == "__main__":
    unittest.main()
