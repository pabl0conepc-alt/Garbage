"""Testes dos conectores OSINT de e-mail e telefone — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_email_phone.FETCH`` trocado por stub).
"""

from __future__ import annotations

import base64
import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_email_phone as ep
from garbage_intel.net import FetchResult, NetworkError

EMAIL = "fulano@exemplo.com"
PHONE = "+5521999999999"

ALL_KEYS = {
    "VERIFALIA_USERNAME": "test-verifalia-user",
    "VERIFALIA_PASSWORD": "test-verifalia-pass",
    "ZEROBOUNCE_API_KEY": "test-zerobounce-key",
    "QUICKEMAILVERIFICATION_API_KEY": "test-qev-key",
    "ABSTRACT_EMAIL_API_KEY": "test-abstract-email-key",
    "MAILBOXVALIDATOR_API_KEY": "test-mailboxvalidator-key",
    "BOUNCER_API_KEY": "test-bouncer-key",
    "ABSTRACT_PHONE_API_KEY": "test-abstract-phone-key",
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


class _EmailPhoneTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = ep.FETCH
        self.stub = _StubFetch(self.routes)
        ep.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        ep.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_email_valido_e_invalido(self):
        self.assertEqual(ep._require_email(EMAIL), EMAIL)
        for bad in ("sem-arroba", "a@b", "@exemplo.com", "a b@exemplo.com", "", "   ", None, 42):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                ep._require_email(bad)

    def test_dominio_valido_e_invalido(self):
        self.assertEqual(ep._require_domain("Exemplo.COM"), "exemplo.com")
        for bad in ("sem-ponto", ".exemplo.com", "exemplo", "", None):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                ep._require_domain(bad)

    def test_telefone_valido_e_invalido(self):
        self.assertEqual(ep._require_phone(PHONE), PHONE)
        self.assertEqual(ep._require_phone("(21) 99999-9999"), "(21) 99999-9999")
        for bad in ("123", "abc", "+55", "1" * 16, "", None):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                ep._require_phone(bad)

    def test_as_bool_strings(self):
        self.assertIs(ep._as_bool("True"), True)
        self.assertIs(ep._as_bool("false"), False)
        self.assertIs(ep._as_bool(True), True)
        self.assertIsNone(ep._as_bool("talvez"))
        self.assertIsNone(ep._as_bool(None))

    def test_nested_bool_formato_abstract(self):
        self.assertIs(ep._nested_bool({"is_mx_found": {"value": True}}, "is_mx_found"), True)
        self.assertIs(ep._nested_bool({"is_mx_found": False}, "is_mx_found"), False)
        self.assertIsNone(ep._nested_bool({}, "is_mx_found"))
        self.assertIsNone(ep._nested_bool(None, "is_mx_found"))


# --- Verifalia --------------------------------------------------------------

_VERIFALIA_COMPLETED = {
    "id": "job-123",
    "status": "Completed",
    "overview": {"total": 1, "deliverable": 1},
    "entries": [{
        "inputData": EMAIL,
        "classification": "Deliverable",
        "status": "Success",
        "isDisposableEmailAddress": False,
        "isRoleAccount": False,
        "isFreeEmailAddress": False,
        "isCatchAll": False,
    }],
}
_VERIFALIA_PROGRESS = {"id": "job-123", "status": "InProgress", "entries": []}


def _verifalia_dispatch(url: str):
    if "waitTime=" in url:
        return 200, _VERIFALIA_COMPLETED, {}
    return 200, _VERIFALIA_COMPLETED, {}


class TestVerifalia(_EmailPhoneTestCase):
    routes = {"https://api.verifalia.com/v2.5/email-validations": _verifalia_dispatch}

    def test_verify_sucesso(self):
        result = ep.verifalia_verify_email(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "verifalia")
        self.assertTrue(result["completed"])
        self.assertEqual(result["classification"], "Deliverable")
        self.assertTrue(result["deliverable"])
        self.assertEqual(result["job_id"], "job-123")
        self.assertIs(result["is_disposable_email"], False)
        self.assertIn("rate_limit", result)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.verifalia.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn("waitTime=15000", url)
        # Basic Auth com usuário e senha do ambiente
        expected = "Basic " + base64.b64encode(
            b"test-verifalia-user:test-verifalia-pass").decode("ascii")
        self.assertEqual(kwargs["headers"]["Authorization"], expected)
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/json")
        body = json.loads(kwargs["body"])
        self.assertEqual(body["entries"][0]["inputData"], EMAIL)

    def test_verify_qualidade_high(self):
        result = ep.verifalia_verify_email(EMAIL, quality="high")
        self.assertTrue(result["ok"])
        body = json.loads(self.stub.calls[-1][1]["body"])
        self.assertEqual(body["quality"], "High")

    def test_job_status_sucesso(self):
        result = ep.verifalia_job_status("job-123")
        self.assertTrue(result["ok"])
        self.assertTrue(result["completed"])
        self.assertEqual(result["classification"], "Deliverable")
        self.assertIn("/email-validations/job-123", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.verifalia.com", kwargs["allowed_hosts"])

    def test_sem_credenciais(self):
        with mock.patch.dict(os.environ, {"VERIFALIA_USERNAME": "", "VERIFALIA_PASSWORD": ""}):
            result = ep.verifalia_verify_email(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("VERIFALIA_USERNAME", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.verifalia_verify_email("nao-e-email")

    def test_qualidade_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            ep.verifalia_verify_email(EMAIL, quality="ultra")

    def test_job_id_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            ep.verifalia_job_status("   ")


class TestVerifaliaInProgress(_EmailPhoneTestCase):
    routes = {"https://api.verifalia.com/v2.5/email-validations": (
        200, _VERIFALIA_PROGRESS, {},
    )}

    def test_job_em_andamento_devolve_job_id(self):
        result = ep.verifalia_verify_email(EMAIL)
        self.assertTrue(result["ok"])
        self.assertFalse(result["completed"])
        self.assertEqual(result["job_id"], "job-123")
        self.assertIsNone(result["classification"])


class TestVerifaliaNotFound(_EmailPhoneTestCase):
    routes = {}

    def test_404_job_nao_encontrado(self):
        result = ep.verifalia_job_status("job-inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertFalse(result["completed"])


# --- ZeroBounce -------------------------------------------------------------

_ZB_VALIDATE = {
    "address": EMAIL, "status": "valid", "sub_status": "",
    "free_email": False, "did_you_mean": "", "account": "fulano",
    "domain": "exemplo.com", "domain_age_days": 3650,
    "smtp_provider": "exemplo", "mx_found": "true",
    "mx_record": "mx.exemplo.com", "firstname": "Fulano",
    "lastname": "Silva", "gender": "male", "country": "BR",
    "region": "RJ", "city": "Niteroi", "zipcode": "24000-000",
    "processed_at": "2026-12-07 01:00:00",
}


class TestZeroBounce(_EmailPhoneTestCase):
    routes = {
        "https://api.zerobounce.net/v2/guessformat": (
            200, {"email": "fulano.silva@exemplo.com", "domain": "exemplo.com",
                  "format": "first.last", "status": "valid", "did_you_mean": "",
                  "other_domain_formats": [{"format": "first_last", "confidence": 0.5}]}, {},
        ),
        "https://api.zerobounce.net/v2/getcredits": (200, {"Credits": "87"}, {}),
        "https://api.zerobounce.net/v2/validate": (200, _ZB_VALIDATE, {}),
    }

    def test_validate_sucesso(self):
        result = ep.zerobounce_validate(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "zerobounce")
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["deliverable"])
        self.assertTrue(result["mx_found"])
        self.assertEqual(result["domain_age_days"], 3650)
        self.assertEqual(result["firstname"], "Fulano")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.zerobounce.net", kwargs["allowed_hosts"])
        self.assertIn("email=fulano%40exemplo.com", url)
        self.assertIn("api_key=test-zerobounce-key", url)

    def test_validate_com_ip(self):
        result = ep.zerobounce_validate(EMAIL, ip_address="192.0.2.10")
        self.assertTrue(result["ok"])
        self.assertIn("ip_address=192.0.2.10", self.stub.calls[-1][0])

    def test_credits_sucesso(self):
        result = ep.zerobounce_credits()
        self.assertTrue(result["ok"])
        self.assertEqual(result["credits"], 87)

    def test_guess_format_sucesso(self):
        result = ep.zerobounce_guess_format("exemplo.com", first_name="Fulano",
                                            last_name="Silva")
        self.assertTrue(result["ok"])
        self.assertEqual(result["email"], "fulano.silva@exemplo.com")
        self.assertEqual(result["format"], "first.last")
        url, _ = self.stub.calls[-1]
        self.assertIn("domain=exemplo.com", url)
        self.assertIn("first_name=Fulano", url)
        self.assertIn("last_name=Silva", url)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"ZEROBOUNCE_API_KEY": ""}):
            result = ep.zerobounce_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("ZEROBOUNCE_API_KEY", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.zerobounce_validate("xyz")

    def test_dominio_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.zerobounce_guess_format("sem-ponto")


class TestZeroBounceInvalid(_EmailPhoneTestCase):
    routes = {"https://api.zerobounce.net/v2/validate": (
        200, dict(_ZB_VALIDATE, status="invalid", sub_status="mailbox_not_found"), {},
    )}

    def test_status_invalid_nao_entregavel(self):
        result = ep.zerobounce_validate(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "invalid")
        self.assertFalse(result["deliverable"])
        self.assertEqual(result["sub_status"], "mailbox_not_found")


class TestZeroBounceError(_EmailPhoneTestCase):
    routes = {"https://api.zerobounce.net/v2/validate": (
        200, {"error": "Invalid API key"}, {},
    )}

    def test_erro_no_json_nao_levanta(self):
        result = ep.zerobounce_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("Invalid API key", result["error"])


class TestZeroBounceRateLimit(_EmailPhoneTestCase):
    routes = {"https://api.zerobounce.net/v2/validate": (
        429, {"error": "too many"}, {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = ep.zerobounce_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


# --- QuickEmailVerification -------------------------------------------------

_QEV_VALID = {
    "result": "valid", "reason": "accepted_email", "disposable": "false",
    "accept_all": "false", "role": "false", "free": "false",
    "safe_to_send": "true", "did_you_mean": "", "success": "true",
    "message": "",
}


class TestQuickEmailVerification(_EmailPhoneTestCase):
    routes = {"https://api.quickemailverification.com/v1/verify": (
        200, _QEV_VALID, {"x-qev-remaining-credits": "2999"},
    )}

    def test_verify_sucesso(self):
        result = ep.quickemailverification_verify(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "quickemailverification")
        self.assertEqual(result["result"], "valid")
        self.assertTrue(result["deliverable"])
        self.assertEqual(result["reason"], "accepted_email")
        self.assertIs(result["disposable"], False)
        self.assertIs(result["safe_to_send"], True)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.quickemailverification.com", kwargs["allowed_hosts"])
        self.assertIn("email=fulano%40exemplo.com", url)
        self.assertIn("apikey=test-qev-key", url)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"QUICKEMAILVERIFICATION_API_KEY": ""}):
            result = ep.quickemailverification_verify(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("QUICKEMAILVERIFICATION_API_KEY", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.quickemailverification_verify("xyz")


class TestQuickEmailVerificationInvalid(_EmailPhoneTestCase):
    routes = {"https://api.quickemailverification.com/v1/verify": (
        200, dict(_QEV_VALID, result="invalid", reason="rejected_email"), {},
    )}

    def test_result_invalid_nao_entregavel(self):
        result = ep.quickemailverification_verify(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"], "invalid")
        self.assertFalse(result["deliverable"])


class TestQuickEmailVerificationHttpError(_EmailPhoneTestCase):
    routes = {"https://api.quickemailverification.com/v1/verify": (
        403, {"message": "forbidden"}, {},
    )}

    def test_403_nao_levanta(self):
        result = ep.quickemailverification_verify(EMAIL)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- Abstract API (e-mail) --------------------------------------------------

_ABSTRACT_EMAIL = {
    "email": EMAIL, "autocorrect": "", "deliverability": "DELIVERABLE",
    "quality_score": "0.9",
    "is_valid_format": {"value": True, "text": "VALID"},
    "is_free_email": {"value": False, "text": "NO"},
    "is_disposable_email": {"value": False, "text": "NO"},
    "is_role_email": {"value": False, "text": "NO"},
    "is_catchall_email": {"value": False, "text": "NO"},
    "is_mx_found": {"value": True, "text": "YES"},
    "is_smtp_valid": {"value": True, "text": "YES"},
}


class TestAbstractEmail(_EmailPhoneTestCase):
    routes = {"https://emailvalidation.abstractapi.com/v1/": (200, _ABSTRACT_EMAIL, {})}

    def test_validate_sucesso(self):
        result = ep.abstract_email_validate(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "abstract_email")
        self.assertEqual(result["deliverability"], "DELIVERABLE")
        self.assertAlmostEqual(result["quality_score"], 0.9)
        self.assertIs(result["is_valid_format"], True)
        self.assertIs(result["is_mx_found"], True)
        self.assertIs(result["is_disposable_email"], False)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("emailvalidation.abstractapi.com", kwargs["allowed_hosts"])
        self.assertIn("api_key=test-abstract-email-key", url)
        self.assertIn("email=fulano%40exemplo.com", url)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"ABSTRACT_EMAIL_API_KEY": ""}):
            result = ep.abstract_email_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("ABSTRACT_EMAIL_API_KEY", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.abstract_email_validate("xyz")


class TestAbstractEmailUnauthorized(_EmailPhoneTestCase):
    routes = {"https://emailvalidation.abstractapi.com/v1/": (
        401, {"error": {"code": 401, "message": "Unauthorized"}}, {},
    )}

    def test_401_nao_levanta(self):
        result = ep.abstract_email_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 401)


# --- MailboxValidator -------------------------------------------------------

_MBV_VALID = {
    "email_address": EMAIL, "domain": "exemplo.com", "is_free": "False",
    "is_disposable": "False", "is_role": "False", "is_syntax": "True",
    "is_domain": "True", "is_mx_found": "True", "smtp_check": "True",
    "is_verified": "True", "is_server_down": "False",
    "is_greylisted": "False", "is_high_risk": "False",
    "is_catchall": "False", "mailboxvalidator_score": "0.95",
    "time_taken": "0.5", "status": "True", "credits_available": "250",
    "error_code": "0", "error_message": "",
}


class TestMailboxValidator(_EmailPhoneTestCase):
    routes = {"https://api.mailboxvalidator.com/v1/validation/single": (
        200, _MBV_VALID, {},
    )}

    def test_validate_sucesso(self):
        result = ep.mailboxvalidator_validate(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "mailboxvalidator")
        self.assertAlmostEqual(result["score"], 0.95)
        self.assertIs(result["is_verified"], True)
        self.assertIs(result["is_smtp_valid"], True)
        self.assertIs(result["is_disposable"], False)
        self.assertEqual(result["credits_available"], 250)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.mailboxvalidator.com", kwargs["allowed_hosts"])
        self.assertIn("email=fulano%40exemplo.com", url)
        self.assertIn("key=test-mailboxvalidator-key", url)
        self.assertIn("format=json", url)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"MAILBOXVALIDATOR_API_KEY": ""}):
            result = ep.mailboxvalidator_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("MAILBOXVALIDATOR_API_KEY", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.mailboxvalidator_validate("xyz")


class TestMailboxValidatorErrorCode(_EmailPhoneTestCase):
    routes = {"https://api.mailboxvalidator.com/v1/validation/single": (
        200, dict(_MBV_VALID, error_code="101", error_message="Invalid API key"), {},
    )}

    def test_error_code_nao_levanta(self):
        result = ep.mailboxvalidator_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("Invalid API key", result["error"])


def _raise_network_error(url: str):
    raise NetworkError("connection to api.mailboxvalidator.com failed")


class TestMailboxValidatorNetworkError(_EmailPhoneTestCase):
    routes = {"https://api.mailboxvalidator.com/v1/validation/single": _raise_network_error}

    def test_falha_de_rede_nao_levanta(self):
        result = ep.mailboxvalidator_validate(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("falha de rede", result["error"])


# --- Bouncer ----------------------------------------------------------------

_BOUNCER_VALID = {
    "email": EMAIL, "status": "deliverable", "reason": "accepted_email",
    "domain": "exemplo.com", "mxRecord": "mx.exemplo.com",
    "disposable": False, "roleAccount": False, "free": False,
    "acceptAll": False,
}


class TestBouncer(_EmailPhoneTestCase):
    routes = {
        "https://api.usebouncer.com/v1.1/credits": (200, {"credits": 42}, {}),
        "https://api.usebouncer.com/v1.1/email/verify": (200, _BOUNCER_VALID, {}),
    }

    def test_verify_sucesso(self):
        result = ep.bouncer_verify_email(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "bouncer")
        self.assertEqual(result["status"], "deliverable")
        self.assertTrue(result["deliverable"])
        self.assertEqual(result["reason"], "accepted_email")
        self.assertIs(result["disposable"], False)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.usebouncer.com", kwargs["allowed_hosts"])
        self.assertIn("email=fulano%40exemplo.com", url)
        self.assertIn("timeout=10", url)
        self.assertEqual(kwargs["headers"]["x-api-key"], "test-bouncer-key")

    def test_verify_timeout_customizado(self):
        result = ep.bouncer_verify_email(EMAIL, timeout=30)
        self.assertTrue(result["ok"])
        self.assertIn("timeout=30", self.stub.calls[-1][0])

    def test_credits_sucesso(self):
        result = ep.bouncer_credits()
        self.assertTrue(result["ok"])
        self.assertEqual(result["credits"], 42)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"BOUNCER_API_KEY": ""}):
            result = ep.bouncer_verify_email(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("BOUNCER_API_KEY", result["error"])

    def test_email_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.bouncer_verify_email("xyz")

    def test_timeout_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.bouncer_verify_email(EMAIL, timeout=0)
        with self.assertRaises(ValidationError):
            ep.bouncer_verify_email(EMAIL, timeout=31)


class TestBouncerRisky(_EmailPhoneTestCase):
    routes = {"https://api.usebouncer.com/v1.1/email/verify": (
        200, dict(_BOUNCER_VALID, status="risky", reason="low_quality"), {},
    )}

    def test_status_risky_nao_entregavel(self):
        result = ep.bouncer_verify_email(EMAIL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "risky")
        self.assertFalse(result["deliverable"])


class TestBouncerInvalidJson(_EmailPhoneTestCase):
    routes = {"https://api.usebouncer.com/v1.1/email/verify": (
        200, b"isto nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = ep.bouncer_verify_email(EMAIL)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Abstract API (telefone) ------------------------------------------------

_ABSTRACT_PHONE = {
    "phone": PHONE, "valid": True,
    "format": {"international": "+55 21 99999-9999", "local": "(21) 99999-9999"},
    "country": {"code": "BR", "name": "Brazil", "prefix": "+55"},
    "location": "Rio de Janeiro", "type": "mobile", "carrier": "Vivo",
}


class TestAbstractPhone(_EmailPhoneTestCase):
    routes = {"https://phonevalidation.abstractapi.com/v1/": (200, _ABSTRACT_PHONE, {})}

    def test_validate_sucesso(self):
        result = ep.abstract_phone_validate(PHONE)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "abstract_phone")
        self.assertIs(result["valid"], True)
        self.assertEqual(result["country_code"], "BR")
        self.assertEqual(result["country_name"], "Brazil")
        self.assertEqual(result["line_type"], "mobile")
        self.assertEqual(result["carrier"], "Vivo")
        self.assertEqual(result["location"], "Rio de Janeiro")
        self.assertEqual(result["format_international"], "+55 21 99999-9999")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("phonevalidation.abstractapi.com", kwargs["allowed_hosts"])
        self.assertIn("api_key=test-abstract-phone-key", url)
        self.assertIn("phone=%2B5521999999999", url)

    def test_validate_com_pais(self):
        result = ep.abstract_phone_validate("21999999999", country="br")
        self.assertTrue(result["ok"])
        self.assertIn("country=BR", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"ABSTRACT_PHONE_API_KEY": ""}):
            result = ep.abstract_phone_validate(PHONE)
        self.assertFalse(result["ok"])
        self.assertIn("ABSTRACT_PHONE_API_KEY", result["error"])

    def test_telefone_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.abstract_phone_validate("abc")

    def test_pais_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            ep.abstract_phone_validate(PHONE, country="BRA")
        with self.assertRaises(ValidationError):
            ep.abstract_phone_validate(PHONE, country="B1")


class TestAbstractPhoneInvalid(_EmailPhoneTestCase):
    routes = {"https://phonevalidation.abstractapi.com/v1/": (
        200, dict(_ABSTRACT_PHONE, valid=False, type="unknown", carrier=""), {},
    )}

    def test_numero_invalido(self):
        result = ep.abstract_phone_validate(PHONE)
        self.assertTrue(result["ok"])
        self.assertIs(result["valid"], False)


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in ep.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(ep.__all__))
        self.assertEqual(len(ep.SOURCES), 7)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in ep.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(ep, name)), name)

    def test_todas_as_fontes_exigem_chave(self):
        for key, source in ep.SOURCES.items():
            self.assertTrue(source["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(ep.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
