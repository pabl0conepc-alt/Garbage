"""OSINT Investigation: target detection, CNPJ (numeric and alphanumeric),
CPF refusal, ambiguity, private ranges and institutional mailboxes."""

import unittest

from garbage_intel import intel
from garbage_intel.errors import ValidationError
from garbage_intel.modules.intel_br_connectors import cnpj_valid, cnpj_with_check_digits, detect, normalize_cnpj
from garbage_intel.osint_targets import detect_target, email_class, ip_category, normalize_domain
from garbage_intel.sniper.policy import classify_value, is_role_address


def alnum_cnpj(first_twelve: str) -> str:
    """Check digits by the Receita Federal rule (ASCII code minus 48)."""
    weights = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    digits = first_twelve
    for size in (12, 13):
        factors = weights if size == 12 else [6, *weights]
        remainder = sum((ord(digits[i]) - 48) * factors[i] for i in range(size)) % 11
        digits += str(0 if remainder < 2 else 11 - remainder)
    return digits


class CnpjTests(unittest.TestCase):
    def test_numeric_cnpj_unchanged(self):
        self.assertTrue(cnpj_valid("11222333000181"))
        self.assertFalse(cnpj_valid("11222333000182"))
        self.assertFalse(cnpj_valid("00000000000000"))
        self.assertEqual(cnpj_with_check_digits("112223330001"), "11222333000181")

    def test_alphanumeric_cnpj_official_example(self):
        # Example published by the Receita Federal for the 2026 format.
        self.assertTrue(cnpj_valid("12ABC34501DE35"))
        self.assertFalse(cnpj_valid("12ABC34501DE36"))
        self.assertEqual(alnum_cnpj("12ABC34501DE"), "12ABC34501DE35")

    def test_alphanumeric_rules(self):
        value = alnum_cnpj("A1B2C3D4E5F6")
        self.assertTrue(cnpj_valid(value))
        self.assertFalse(cnpj_valid(value[:12] + "AB"), "check digits are always numeric")
        self.assertFalse(cnpj_valid(value.lower()), "validation works on the upper-case form")
        self.assertEqual(normalize_cnpj("12.abc.345/01de-35"), "12ABC34501DE35")
        self.assertEqual(normalize_cnpj("12.ABC.345/01DE-34"), "")

    def test_detection_keeps_letters(self):
        self.assertEqual(detect("12.ABC.345/01DE-35"), {"type": "cnpj", "value": "12ABC34501DE35", "label": "CNPJ alfanumérico"})
        self.assertEqual(detect("11.222.333/0001-81")["value"], "11222333000181")
        self.assertEqual(intel.detect_artifact("12ABC34501DE35")["type"], "cnpj")

    def test_runtime_does_not_send_alphanumeric_cnpj_to_numeric_sources(self):
        self.assertIn("br-documents", intel.ALPHANUMERIC_CNPJ_CONNECTORS)
        for connector in intel.connectors():
            if "cnpj" in connector.accepts and connector.network:
                self.assertNotIn(connector.connector_id, intel.ALPHANUMERIC_CNPJ_CONNECTORS)


class TargetDetectionTests(unittest.TestCase):
    def kind(self, value, forced=None):
        return detect_target(value, forced)["type"]

    def test_types(self):
        self.assertEqual(self.kind("example.com"), "domain")
        self.assertEqual(self.kind("https://example.com/contato"), "url")
        self.assertEqual(self.kind("8.8.8.8"), "ipv4")
        self.assertEqual(self.kind("2606:4700::1111"), "ipv6")
        self.assertEqual(self.kind("8.8.8.0/24"), "cidr")
        self.assertEqual(self.kind("AS15169"), "asn")
        self.assertEqual(self.kind("contato@example.com"), "email")
        self.assertEqual(self.kind("+55 11 98765-4321"), "phone")
        self.assertEqual(self.kind("11.222.333/0001-81"), "cnpj")
        self.assertEqual(self.kind("12.ABC.345/01DE-35"), "cnpj")
        self.assertEqual(self.kind("org:Empresa Exemplo"), "organization")

    def test_ipv4_ipv6_validation(self):
        for bad in ("256.1.1.1", "1.2.3", "2001:db8:::1"):
            with self.assertRaises(ValidationError):
                detect_target(bad, "ipv4" if "." in bad else "ipv6")
        with self.assertRaises(ValidationError):
            detect_target("8.8.8.8", "ipv6")

    def test_cpf_is_accepted_offline_only_and_person_search_refused(self):
        for value, forced in (("111.444.777-35", None), ("cpf:11144477735", None), ("11144477735", "cpf")):
            result = detect_target(value, forced)
            self.assertEqual((result["type"], result["value"], result["scope"]), ("cpf", "11144477735", "offline"))
            self.assertTrue(result["facts"]["valid"])
            self.assertIn("não são consultados", " ".join(result["warnings"]))
        self.assertFalse(detect_target("111.444.777-36")["facts"]["valid"])
        with self.assertRaises(ValidationError):
            detect_target("pessoa:Fulano")

    def test_eleven_digits_are_ambiguous_until_the_analyst_chooses_phone(self):
        # 11987654374 is a mobile shape and also has valid CPF check digits.
        result = detect_target("11987654374")
        self.assertEqual(result["type"], "ambiguous")
        self.assertEqual(result["candidates"], ["cpf", "phone"])
        self.assertEqual(result["value"], "", "an ambiguous value is not kept")
        self.assertTrue(result["local_only"])
        self.assertEqual(detect_target("11987654374", "cpf")["type"], "cpf")
        self.assertEqual(detect_target("11987654374", "phone")["value"], "+5511987654374")
        self.assertEqual(detect_target("11144477735")["type"], "ambiguous")
        # Not a valid CPF: a phone shape, no ambiguity.
        self.assertEqual(self.kind("11987654321"), "phone")

    def test_free_text_is_not_queried_as_a_person(self):
        result = detect_target("Maria Souza")
        self.assertEqual(result["type"], "ambiguous")
        self.assertEqual(result["candidates"], ["organization", "name", "username"])
        self.assertEqual(self.kind("Maria Souza", "organization"), "organization")

    def test_private_and_reserved_addresses_stay_local(self):
        for value in ("10.1.2.3", "127.0.0.1", "169.254.1.1", "100.64.0.1", "192.0.2.7", "fe80::1", "fd00::1", "::ffff:10.0.0.1"):
            result = detect_target(value)
            self.assertTrue(result["local_only"], value)
            self.assertEqual(result["scope"], "offline")
        self.assertFalse(detect_target("8.8.8.8")["local_only"])
        self.assertEqual(detect_target("10.0.0.0/8")["scope"], "offline")
        self.assertEqual(detect_target("server.internal")["scope"], "offline")
        self.assertEqual(detect_target("http://192.168.0.1/admin")["scope"], "offline")
        self.assertEqual(detect_target("AS64512")["scope"], "offline")
        import ipaddress
        self.assertEqual(ip_category(ipaddress.ip_address("100.64.0.1")), "CGNAT (RFC 6598)")

    def test_cidr_size_limit(self):
        with self.assertRaises(ValidationError):
            detect_target("4.0.0.0/7")
        with self.assertRaises(ValidationError):
            detect_target("2001::/16")
        self.assertEqual(self.kind("4.0.0.0/8"), "cidr")

    def test_url_credentials_and_schemes_refused(self):
        with self.assertRaises(ValidationError):
            detect_target("https://user:secret@example.com/")
        with self.assertRaises(ValidationError):
            detect_target("ftp://example.com/")

    def test_idn(self):
        self.assertEqual(normalize_domain("Bücher.de"), ("xn--bcher-kva.de", "bücher.de"))
        result = detect_target("bücher.de")
        self.assertEqual(result["value"], "xn--bcher-kva.de")
        self.assertTrue(result["facts"]["idn"])

    def test_email_classes_and_scope(self):
        self.assertEqual(email_class("gmail.com"), "provedor gratuito")
        self.assertEqual(email_class("mailinator.com"), "descartável")
        self.assertEqual(email_class("empresa.com.br"), "corporativo")
        corporate = detect_target("comercial@empresa.com.br")
        self.assertEqual(corporate["scope"], "full")
        self.assertTrue(corporate["facts"]["generic"])
        self.assertEqual(detect_target("fulano@gmail.com")["facts"]["class"], "provedor gratuito")
        self.assertEqual(detect_target("x@server.local")["scope"], "offline")
        for bad in ("a..b@example.com", "@example.com", "a@b", "a@-x.com"):
            with self.assertRaises(ValidationError):
                detect_target(bad, "email")

    def test_phone_facts(self):
        result = detect_target("(11) 3456-7890")
        self.assertEqual(result["facts"]["ddd"], "11")
        self.assertEqual(result["scope"], "offline")
        self.assertTrue(any("portabilidade" in item for item in result["warnings"]))
        service = detect_target("0800 123 4567")
        self.assertEqual(service["facts"]["service"], "0800")

    def test_username_and_name(self):
        self.assertEqual(detect_target("user:@octocat")["value"], "octocat")
        self.assertEqual(detect_target("octocat", "username")["type"], "username")
        name = detect_target("nome:Empresa Exemplo Ltda")
        self.assertEqual((name["type"], name["scope"]), ("name", "links"))
        with self.assertRaises(ValidationError):
            detect_target("a b c!", "username")

    def test_input_limits(self):
        with self.assertRaises(ValidationError):
            detect_target("a" * 501)
        with self.assertRaises(ValidationError):
            detect_target("example.com\x00")
        with self.assertRaises(ValidationError):
            detect_target("x", "hash")


class InstitutionalContactTests(unittest.TestCase):
    def test_portuguese_role_mailboxes(self):
        for local in ("contato", "suporte", "comercial", "sac", "privacidade", "security"):
            self.assertTrue(is_role_address(f"{local}@empresa.com.br"), local)
        self.assertFalse(is_role_address("joao.silva@empresa.com.br"))

    def test_service_numbers_and_published_phones_are_kept(self):
        self.assertEqual(classify_value("0800 123 4567", "empresa.com.br"), (True, ""))
        self.assertFalse(classify_value("(11) 3456-7890", "empresa.com.br")[0])
        self.assertEqual(classify_value("(11) 3456-7890", "empresa.com.br", "published-phone"), (True, ""))
        self.assertFalse(classify_value("111.444.777-35", "empresa.com.br", "published-phone")[0])


if __name__ == "__main__":
    unittest.main()
