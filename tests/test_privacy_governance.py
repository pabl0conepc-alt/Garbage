"""Regressions for W7-SCAN-11-01 (G-1042) and the credential regex caveat.

Synthetic, in-memory inputs only: no network, no subprocess, no real personal
data.  Execute with ``python3 -m unittest tests.test_privacy_governance``.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel import privacy_governance as pg
from garbage_intel.data_governance import scan_config_for_secrets

# Variants the sharing policy must recognise after ``_field_key`` normalisation.
# Kept here independently of the implementation so removing an alias fails.
_CONTACT_VARIANTS = (
    "email", "e-mail", "e mail", "e_mail", "email address", "e-mail address",
    "email_address", "mail", "correo", "correio",
    "phone", "telephone", "telefone", "celular", "cel", "cell", "cellphone",
    "mobile", "mobile phone", "mobile-phone", "mobile_phone", "phone number",
    "phone_number", "numero de telefone", "numero_telefone", "fone",
    "cpf", "cnpj", "rg", "passport", "passport number", "document",
    "documento", "document number", "document_number", "id number",
    "id_number", "ssn", "nis",
    "contact", "contato", "person", "person name", "person_name", "fullname",
    "full name", "nome completo", "nome_completo", "name", "nome",
    "first name", "last name", "given name", "family name", "surname",
    "sobrenome", "username", "usuario", "profile", "perfil", "address",
    "endereco", "birthdate", "data de nascimento", "data_nascimento",
)


class ReportProbeTests(unittest.TestCase):
    """The two exact probes from docs/W7_SCAN_11.md."""

    def _assert_fail_closed(self, record: dict) -> dict:
        result = pg.share_case_fields(record, "public")
        self.assertEqual(result["shared"], {})
        self.assertEqual(result["fields_kept"], 0)
        self.assertTrue(
            any("personal-entity" in item for item in result["dropped"]),
            result["dropped"],
        )
        self.assertNotIn("555", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("Joao", json.dumps(result, ensure_ascii=False))
        return result

    def test_mobile_phone_hyphenated_type_is_dropped(self) -> None:
        result = self._assert_fail_closed(
            {"type": "mobile-phone", "value": "+1 415 555 2671"}
        )
        self.assertEqual(result["dropped"], ["/personal-entity"])

    def test_full_name_with_space_type_is_dropped(self) -> None:
        result = self._assert_fail_closed(
            {"type": "full name", "value": "Joao Silva"}
        )
        self.assertEqual(result["dropped"], ["/personal-entity"])


class ContactAliasCoverageTests(unittest.TestCase):
    def test_every_contact_alias_is_normalized_and_personal(self) -> None:
        for alias in _CONTACT_VARIANTS:
            with self.subTest(alias=alias):
                key = pg._field_key(alias)
                self.assertTrue(key)
                self.assertIn(key, pg.CONTACT_ENTITY_TYPES)
                self.assertIn(key, pg.PERSONAL_ENTITY_TYPES)
                for field in ("type", "entity_type"):
                    result = pg.share_case_fields(
                        {field: alias, "value": "Joao Silva"}, "public"
                    )
                    self.assertEqual(result["shared"], {})
                    self.assertTrue(
                        any("personal-entity" in item for item in result["dropped"])
                    )

    def test_normalized_spellings_fail_closed_without_listing_every_case(self) -> None:
        for alias in ("MOBILE-PHONE", "  Full  Name  ", "E-Mail Address", "CPF"):
            with self.subTest(alias=alias):
                result = pg.share_case_fields(
                    {"entity_type": alias, "value": "Joao Silva"}, "public"
                )
                self.assertEqual(result["shared"], {})
                self.assertTrue(
                    any("personal-entity" in item for item in result["dropped"])
                )

    def test_policy_snapshot_types_are_normalized(self) -> None:
        kinds = pg.sharing_policy_snapshot()["personal_entity_types"]
        self.assertEqual(kinds, sorted(set(kinds)))
        for kind in kinds:
            with self.subTest(kind=kind):
                self.assertEqual(kind, pg._field_key(kind))
                self.assertNotIn("-", kind)
                self.assertNotIn(" ", kind)

    def test_unrelated_entity_is_still_shared(self) -> None:
        record = {"type": "domain", "value": "example.org"}
        result = pg.share_case_fields(record, "public")
        self.assertEqual(result["shared"], record)
        self.assertEqual(result["dropped"], [])


class CredentialRegexTests(unittest.TestCase):
    def test_query_parameter_is_not_folded_into_secret(self) -> None:
        text = "password=sk-live-9f8e7d6c5b4a3210&x=1"
        findings = [
            item for item in scan_config_for_secrets(text)
            if item.kind == "credential_assignment"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].length, len("sk-live-9f8e7d6c5b4a3210"))
        self.assertNotIn("x=1", findings[0].masked())

    def test_base64_padding_is_kept_in_secret(self) -> None:
        findings = scan_config_for_secrets('api_key="c2VjcmV0=="')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].length, len("c2VjcmV0=="))


if __name__ == "__main__":
    unittest.main()
