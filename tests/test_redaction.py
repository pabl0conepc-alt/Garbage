"""Privacy controls G-1026 and G-1027: secrets must not reach errors or logs."""

import base64
import unittest
from unittest.mock import patch
from urllib.parse import quote

from garbage_intel import intel
from garbage_intel.intel import ConnectorContext, _run_one, connectors
from garbage_intel.modules import intel_open_connectors as shared
from garbage_intel.redaction import MAX_LOG_CHARS, mask_error, mask_secrets, sanitize_log

SECRET = "sk-live-9f8e7d6c5b4a3210"


class MaskSecretsTests(unittest.TestCase):
    def test_known_secret_is_removed_but_context_survives(self):
        message = f"GET https://api.example/v1/host failed with key {SECRET}"
        result = mask_secrets(message, SECRET)
        self.assertNotIn(SECRET, result)
        self.assertIn("***", result)
        self.assertIn("GET https://api.example/v1/host failed", result)

    def test_encoded_secret_variants_are_removed(self):
        encoded = quote(SECRET, safe="")
        double_encoded = quote(encoded, safe="")
        for message in (
            f"upstream said api_key={encoded} for host 192.0.2.10",
            f"upstream said api_key={double_encoded}",
            f'{{"x-apikey": "{SECRET}"}}',
        ):
            with self.subTest(message=message):
                result = mask_secrets(message, SECRET)
                self.assertNotIn(SECRET, result)
                self.assertNotIn(encoded, result)
                self.assertNotIn(double_encoded, result)
                self.assertIn("***", result)

    def test_unknown_credentials_are_masked_by_shape(self):
        cases = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature",
            "x-apikey: abcdef1234567890abcdef",
            "?api_key=another-secret-123&verbose=1",
            '"client_secret": "another-secret-123"',
        )
        for message in cases:
            with self.subTest(message=message):
                result = mask_secrets(message)
                self.assertNotIn("another-secret-123", result)
                self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", result)
                self.assertNotIn("abcdef1234567890abcdef", result)
                self.assertIn("***", result)
        self.assertIn("verbose=1", mask_secrets(cases[2]))

    def test_key_echoed_with_different_casing_is_masked(self):
        result = mask_secrets(f"upstream rejected {SECRET.upper()} for host 192.0.2.10", SECRET)
        self.assertNotIn(SECRET.upper(), result)
        self.assertIn("***", result)
        self.assertIn("192.0.2.10", result)

    def test_key_split_across_lines_or_control_chars_is_masked(self):
        for separator in ("\n", "\r\n", "\t", "\x00", "\u2028"):
            with self.subTest(separator=repr(separator)):
                message = f"upstream said {SECRET[:12]}{separator}{SECRET[12:]} end"
                result = mask_secrets(message, SECRET)
                self.assertNotIn(SECRET[:12], result)
                self.assertNotIn(SECRET[12:], result)
                self.assertIn("***", result)

    def test_lower_case_percent_encoding_and_urlsafe_base64_are_masked(self):
        secret = "s3cr3t+/=value"
        encoded = quote(secret, safe="").lower()
        self.assertNotIn(secret, mask_secrets(f"invalid {encoded}", secret))
        self.assertIn("***", mask_secrets(f"invalid {encoded}", secret))
        token = "????????"
        urlsafe = base64.urlsafe_b64encode(token.encode("ascii")).decode("ascii")
        result = mask_secrets(f"invalid {urlsafe}", token)
        self.assertNotIn(urlsafe, result)
        self.assertIn("***", result)

    def test_short_and_empty_secrets_do_not_erase_the_message(self):
        self.assertEqual(mask_secrets("key is x", "", "x"), "key is x")
        self.assertEqual(mask_secrets("", SECRET), "")
        self.assertEqual(mask_secrets(None, SECRET), "")

    def test_mask_error_has_a_readable_fallback(self):
        class EmptyError(Exception):
            pass

        self.assertEqual(mask_error(EmptyError(), fallback="connector failed"), "connector failed")
        self.assertNotIn(SECRET, mask_error(ValueError(f"bad {SECRET}"), SECRET, fallback="connector failed"))


class SanitizeLogTests(unittest.TestCase):
    def test_newlines_are_flattened_and_text_is_bounded(self):
        result = sanitize_log("GET /api\r\ninjected: alert\n" + "x" * (MAX_LOG_CHARS + 50))
        self.assertNotIn("\n", result)
        self.assertNotIn("\r", result)
        self.assertLessEqual(len(result), MAX_LOG_CHARS + 1)
        self.assertTrue(result.endswith("…"))

    def test_all_line_breaking_controls_are_flattened(self):
        message = "GET /api\u2028injected: alert\vsecondary\x00third\x7ffourth"
        result = sanitize_log(message)
        self.assertNotIn("\u2028", result)
        self.assertNotIn("\v", result)
        self.assertNotIn("\x00", result)
        self.assertNotIn("\x7f", result)
        self.assertIn("injected: alert secondary third fourth", result)

    def test_bound_includes_the_truncation_marker(self):
        result = sanitize_log("x" * (MAX_LOG_CHARS + 50))
        self.assertEqual(len(result), MAX_LOG_CHARS)
        self.assertTrue(result.endswith("…"))

    def test_query_token_in_request_line_is_masked(self):
        result = sanitize_log(f'"GET /api/keys?token={SECRET} HTTP/1.1" 200 -')
        self.assertNotIn(SECRET, result)
        self.assertIn("***", result)
        self.assertIn('"GET /api/keys?token=*** HTTP/1.1" 200 -', result)

    def test_known_secret_is_masked_even_without_credential_field(self):
        self.assertNotIn(SECRET, sanitize_log(f"connector said {SECRET}", SECRET))


class ApiErrorTests(unittest.TestCase):
    def test_validation_error_response_masks_credential_field(self):
        from garbage_intel.api import RequestHandler
        from garbage_intel.errors import ValidationError

        captured: dict[str, object] = {}
        handler = RequestHandler.__new__(RequestHandler)
        handler._error = lambda status, message, code="ERROR": captured.update(
            status=status, message=message, code=code
        )
        handler._handle_app_error(ValidationError(f"invalid api_key={SECRET}"))
        self.assertNotIn(SECRET, str(captured["message"]))
        self.assertIn("***", str(captured["message"]))
        self.assertIn("invalid api_key", str(captured["message"]))


class ConnectorErrorTests(unittest.TestCase):
    def test_run_one_scrubs_encoded_key_echoed_by_provider(self):
        shodan = next(item for item in connectors() if item.connector_id == "shodan")

        def leaky(url, **options):
            raise intel.NetworkError(f"request {url} failed: api_key={quote(SECRET, safe='')}")

        with patch.object(shared, "FETCH", leaky):
            _, _, error, _ = _run_one(shodan, ConnectorContext("", "ipv4", "192.0.2.10", None, SECRET))
        self.assertNotIn(SECRET, error)
        self.assertNotIn(quote(SECRET, safe=""), error)
        self.assertIn("***", error)
        self.assertIn("192.0.2.10", error)


if __name__ == "__main__":
    unittest.main()
