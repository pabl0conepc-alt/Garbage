"""G8 — Vazamentos: HIBP k-anonymity, combo lists, stealer logs e pares
de credenciais. Fixtures 100% sintéticas e inventadas, sem rede ao vivo."""

import hashlib
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_breaches as breaches
from garbage_intel.net import FetchResult

# E-mails e senhas fictícios, inventados só para os testes.
CORPUS_TEXT = """\
# combo list fictícia de teste
ana.exemplo@exemplo.com:SenhaForte123!
bruno.exemplo@teste.org:qwerty123
carla.exemplo@exemplo.com:SenhaForte123!
ana.exemplo@exemplo.com:outraSenha99
davi.exemplo@teste.org;123456
elisa.exemplo@outro.net|abcDEF123
linha sem separador
:senha sem usuario
felipe.exemplo@exemplo.com:
"""

CORPUS = breaches.breach_corpus_parse(CORPUS_TEXT)


def result(url, status, body, headers=None):
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def hibp_fetch(password, count, status=200):
    """Mock do HIBP: devolve a faixa com o sufixo da senha e o count dado."""
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    suffix = digest[5:]
    body = f"{suffix}:{count}\nAAAAABBBBBBCCCCC00000111112222233333:42\n".encode()

    def fetch(url, **options):
        assert url == f"https://api.pwnedpasswords.com/range/{digest[:5]}"
        assert options.get("allowed_hosts") == ("api.pwnedpasswords.com",)
        return result(url, status, body)

    return fetch


class PasswordBreachCountTests(unittest.TestCase):
    def test_breached_password_returns_count(self):
        with patch.object(breaches, "FETCH", hibp_fetch("SenhaForte123!", 3712)):
            found = breaches.password_breach_count("SenhaForte123!")
        self.assertEqual(found, {"count": 3712, "breached": True, "prefix": hashlib.sha1(b"SenhaForte123!").hexdigest().upper()[:5]})

    def test_not_breached_password_returns_zero(self):
        with patch.object(breaches, "FETCH", hibp_fetch("Xy9!qwerty-inventada", 0)):
            found = breaches.password_breach_count("Xy9!qwerty-inventada")
        self.assertEqual(found["count"], 0)
        self.assertFalse(found["breached"])

    def test_rate_limited_raises_network_error(self):
        from garbage_intel.net import NetworkError

        with patch.object(breaches, "FETCH", hibp_fetch("SenhaForte123!", 1, status=429)):
            with self.assertRaises(NetworkError):
                breaches.password_breach_count("SenhaForte123!")

    def test_empty_password_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.password_breach_count("   ")


class BreachCorpusParseTests(unittest.TestCase):
    def test_parses_colon_semicolon_and_pipe(self):
        emails = [record["email"] for record in CORPUS]
        self.assertIn("ana.exemplo@exemplo.com", emails)
        self.assertIn("davi.exemplo@teste.org", emails)
        self.assertIn("elisa.exemplo@outro.net", emails)

    def test_password_may_contain_separator(self):
        records = breaches.breach_corpus_parse("alguem@exemplo.com:senha:com:dois-pontos\n")
        self.assertEqual(records[0]["password"], "senha:com:dois-pontos")

    def test_invalid_lines_are_skipped_and_line_numbers_kept(self):
        self.assertEqual(len(CORPUS), 6)
        self.assertEqual(CORPUS[0]["line"], 2)
        self.assertEqual(CORPUS[0]["password"], "SenhaForte123!")

    def test_non_string_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.breach_corpus_parse(123)


class BreachCorpusStatsTests(unittest.TestCase):
    def test_stats(self):
        stats = breaches.breach_corpus_stats(CORPUS)
        self.assertEqual(stats["total"], 6)
        self.assertEqual(stats["unique_emails"], 5)
        self.assertEqual(stats["unique_passwords"], 5)
        self.assertEqual(stats["domains"]["exemplo.com"], 3)
        self.assertEqual(stats["domains"]["teste.org"], 2)
        self.assertEqual(stats["top_passwords"][0], {"password": "SenhaForte123!", "count": 2})
        self.assertIn("somente_digitos", stats["patterns"])
        self.assertIn("mista_complexa", stats["patterns"])

    def test_empty_corpus(self):
        stats = breaches.breach_corpus_stats([])
        self.assertEqual(stats, {"total": 0, "unique_emails": 0, "unique_passwords": 0, "domains": {}, "patterns": {}, "top_passwords": []})


class PasteUrlBuildersTests(unittest.TestCase):
    def test_builds_all_engines_with_encoded_query(self):
        urls = breaches.paste_url_builders("ana.exemplo@exemplo.com")
        self.assertEqual(set(urls), {"google", "bing", "duckduckgo", "yandex"})
        for url in urls.values():
            self.assertIn("pastebin.com", url)
            self.assertIn("ana.exemplo", url)

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.paste_url_builders("")


class StealerLogIndicatorsTests(unittest.TestCase):
    def test_dict_input(self):
        data = {
            "urls": ["https://banco-ficticio.example/login", "https://banco-ficticio.example/login"],
            "logins": [{"username": "ana.exemplo", "password": "SenhaForte123!", "url": "https://banco-ficticio.example/login"}],
            "wallets": [{"address": "0x" + "ab" * 20, "coin": "ETH"}],
        }
        found = breaches.stealer_log_indicators(data)
        self.assertEqual(found["urls"], ["https://banco-ficticio.example/login"])
        self.assertEqual(found["logins"][0]["username"], "ana.exemplo")
        self.assertEqual(found["wallets"][0]["coin"], "ETH")

    def test_redline_like_text(self):
        text = """\
URL: https://loja-ficticia.example/conta
Login: ana.exemplo:SenhaForte123!
URL: https://outra-loja.example/entrar
Login: bruno.exemplo
Senha: qwerty123
0x""" + "cd" * 20 + """
"""
        found = breaches.stealer_log_indicators(text)
        self.assertIn("https://loja-ficticia.example/conta", found["urls"])
        self.assertIn("https://outra-loja.example/entrar", found["urls"])
        self.assertEqual(len(found["logins"]), 2)
        self.assertEqual(found["logins"][0], {"username": "ana.exemplo", "password": "SenhaForte123!", "url": "https://loja-ficticia.example/conta"})
        self.assertEqual(found["logins"][1]["username"], "bruno.exemplo")
        self.assertEqual(found["logins"][1]["password"], "qwerty123")
        self.assertEqual(found["wallets"][0]["coin"], "ETH")

    def test_json_string_input(self):
        found = breaches.stealer_log_indicators('{"urls": ["https://exemplo.com"], "logins": [], "wallets": []}')
        self.assertEqual(found["urls"], ["https://exemplo.com"])

    def test_invalid_type_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.stealer_log_indicators(42)


class ComboListDedupeTests(unittest.TestCase):
    def test_dedupe_keeps_first_and_merges_sources(self):
        records = [
            {"email": "Ana.Exemplo@exemplo.com", "password": "SenhaForte123!", "source": "vazamento-a"},
            {"email": "ana.exemplo@exemplo.com", "password": "SenhaForte123!", "source": "vazamento-b"},
            {"email": "ana.exemplo@exemplo.com", "password": "SenhaForte123!", "source": "vazamento-a"},
            {"email": "bruno.exemplo@teste.org", "password": "qwerty123", "source": "vazamento-a"},
        ]
        deduped = breaches.combo_list_dedupe(records)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0]["email"], "ana.exemplo@exemplo.com")
        self.assertEqual(deduped[0]["sources"], ["vazamento-a", "vazamento-b"])
        self.assertEqual(deduped[1]["sources"], ["vazamento-a"])

    def test_records_without_source_get_empty_sources(self):
        deduped = breaches.combo_list_dedupe([{"email": "a@exemplo.com", "password": "x"}])
        self.assertEqual(deduped[0]["sources"], [])


class BreachEmailCheckLocalTests(unittest.TestCase):
    def test_found_case_insensitive(self):
        found = breaches.breach_email_check_local("ANA.EXEMPLO@EXEMPLO.COM", CORPUS)
        self.assertTrue(found["found"])
        self.assertEqual(len(found["entries"]), 2)
        self.assertEqual(found["email"], "ana.exemplo@exemplo.com")

    def test_not_found(self):
        found = breaches.breach_email_check_local("ninguem@exemplo.com", CORPUS)
        self.assertFalse(found["found"])
        self.assertEqual(found["entries"], [])

    def test_invalid_email_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.breach_email_check_local("nao-e-email", CORPUS)


class BreachTimelineTests(unittest.TestCase):
    def test_groups_by_date_and_source_sorted(self):
        records = [
            {"date": "2026-03-02T10:00:00", "source": "vazamento-b"},
            {"date": "2026-01-15", "source": "vazamento-a"},
            {"date": "2026-01-15", "source": "vazamento-a"},
            {"date": "2026-01-15", "source": "vazamento-b"},
            {"date": "sem-data", "source": "vazamento-a"},
            {"source": "vazamento-a"},
        ]
        timeline = breaches.breach_timeline(records)
        self.assertEqual(
            timeline,
            [
                {"date": "2026-01-15", "source": "vazamento-a", "count": 2},
                {"date": "2026-01-15", "source": "vazamento-b", "count": 1},
                {"date": "2026-03-02", "source": "vazamento-b", "count": 1},
            ],
        )

    def test_missing_source_becomes_unknown(self):
        timeline = breaches.breach_timeline([{"date": "2026-02-01"}])
        self.assertEqual(timeline, [{"date": "2026-02-01", "source": "desconhecida", "count": 1}])


class CredentialPairValidateTests(unittest.TestCase):
    def test_strong_pair_is_valid(self):
        result = breaches.credential_pair_validate({"email": "ana.exemplo@exemplo.com", "password": "SenhaForte123!"})
        self.assertTrue(result["valid"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["strength"], "forte")

    def test_weak_password_is_flagged(self):
        result = breaches.credential_pair_validate({"email": "ana.exemplo@exemplo.com", "password": "123456"})
        self.assertFalse(result["valid"])
        self.assertEqual(result["strength"], "fraca")
        self.assertIn("senha com menos de 8 caracteres", result["reasons"])

    def test_invalid_email_and_missing_password(self):
        result = breaches.credential_pair_validate({"email": "nao-e-email"})
        self.assertFalse(result["valid"])
        self.assertIn("email inválido", result["reasons"])
        self.assertIn("falta a senha", result["reasons"])

    def test_username_instead_of_email(self):
        result = breaches.credential_pair_validate({"username": "ana.exemplo", "password": "Abcdef12"})
        self.assertTrue(result["valid"])
        self.assertEqual(result["strength"], "media")

    def test_non_dict_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            breaches.credential_pair_validate("ana:senha")


if __name__ == "__main__":
    unittest.main()
