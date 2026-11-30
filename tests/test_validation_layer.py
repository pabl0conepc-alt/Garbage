"""Tests for the shared validation layer and its API/CLI consistency."""

import contextlib
import io
import tempfile
import unittest
import uuid
from pathlib import Path

from garbage_intel.api import RequestHandler, _query_int
from garbage_intel.cli import main
from garbage_intel.errors import (
    AppError,
    ConflictError,
    InvalidIdentifierError,
    InvalidPathError,
    ModuleDisabledError,
    NotFoundError,
    PayloadTooLargeError,
    UnsupportedMediaTypeError,
    ValidationError,
)
from garbage_intel.validation import (
    MAX_PAYLOAD_BYTES,
    bounded_bytes,
    bounded_int,
    bounded_list,
    boolean_value,
    choice,
    clean_text,
    existing_file,
    identifier,
    optional_choice,
    parse_integer,
    reject_unknown_fields,
    require_string,
    safe_path,
    safe_reference,
    search_pattern,
    uuid_identifier,
)


class ErrorModelTests(unittest.TestCase):
    def test_existing_errors_keep_status_code_and_message(self):
        self.assertEqual(ValidationError("bad").status, 400)
        self.assertEqual(ValidationError("bad").code, "VALIDATION_ERROR")
        self.assertEqual(NotFoundError("gone").status, 404)
        self.assertEqual(ConflictError("clash").status, 409)
        self.assertEqual(ModuleDisabledError("off").code, "MODULE_DISABLED")
        self.assertEqual(str(ValidationError("bad")), "bad")
        self.assertIsInstance(ValidationError("bad"), ValueError)

    def test_new_errors_are_additive_validation_errors(self):
        for error in (
            InvalidIdentifierError("id"),
            InvalidPathError("path"),
            PayloadTooLargeError("size"),
        ):
            self.assertIsInstance(error, ValidationError)
            self.assertIsInstance(error, AppError)
        self.assertEqual(InvalidIdentifierError("id").code, "INVALID_IDENTIFIER")
        self.assertEqual(InvalidPathError("path").code, "INVALID_PATH")
        self.assertEqual(PayloadTooLargeError("size").status, 413)
        self.assertEqual(UnsupportedMediaTypeError("type").status, 415)
        self.assertEqual(UnsupportedMediaTypeError("type").code, "UNSUPPORTED_MEDIA_TYPE")

    def test_as_dict_is_json_ready_and_includes_metadata(self):
        error = ValidationError(
            "value is too long", field="value", detail="maximum is 10"
        )
        self.assertEqual(
            error.as_dict(),
            {
                "error": "value is too long",
                "code": "VALIDATION_ERROR",
                "status": 400,
                "field": "value",
                "detail": "maximum is 10",
            },
        )
        self.assertNotIn("field", ValidationError("plain").as_dict())


class LegacyHelperTests(unittest.TestCase):
    def test_clean_text_contract(self):
        self.assertEqual(clean_text("  ok  ", "field"), "ok")
        self.assertEqual(clean_text(None, "field", default="fallback"), "fallback")
        with self.assertRaisesRegex(ValidationError, "must be a string"):
            clean_text(7, "field")
        with self.assertRaisesRegex(ValidationError, "control characters"):
            clean_text("a\x00b", "field")
        with self.assertRaisesRegex(ValidationError, "must not be empty"):
            clean_text("  ", "field", required=True)
        with self.assertRaisesRegex(ValidationError, "exceeds 3 characters"):
            clean_text("four", "field", max_length=3)

    def test_choices_and_references(self):
        self.assertEqual(choice("b", ("a", "b"), "mode"), "b")
        self.assertEqual(optional_choice(None, ("a", "b"), "mode", "a"), "a")
        with self.assertRaisesRegex(ValidationError, "must be one of: a, b"):
            choice("c", ("a", "b"), "mode")
        self.assertEqual(safe_reference("https://example.test/x"), "https://example.test/x")
        self.assertEqual(safe_reference("note:manual"), "note:manual")
        with self.assertRaisesRegex(ValidationError, "must use an http"):
            safe_reference("javascript:alert(1)")
        self.assertEqual(search_pattern("a%b_c\\d"), "%a\\%b\\_c\\\\d%")

    def test_bounded_int_contract(self):
        self.assertEqual(bounded_int(None, "limit", 1, 10, 5), 5)
        self.assertEqual(bounded_int(3, "limit", 1, 10, 5), 3)
        with self.assertRaisesRegex(ValidationError, "must be an integer"):
            bounded_int(True, "limit", 1, 10, 5)
        with self.assertRaisesRegex(ValidationError, "between 1 and 10"):
            bounded_int(11, "limit", 1, 10, 5)


class StringNumberListTests(unittest.TestCase):
    def test_require_string_preserves_content(self):
        self.assertEqual(require_string("  raw\n", "content"), "  raw\n")
        with self.assertRaisesRegex(ValidationError, "content must be a string"):
            require_string(None, "content")
        with self.assertRaisesRegex(ValidationError, "exceeds 2 characters"):
            require_string("abc", "content", max_length=2)

    def test_parse_integer_accepts_ints_decimal_strings_and_bounds(self):
        self.assertEqual(parse_integer(7, "limit"), 7)
        self.assertEqual(parse_integer(" 42 ", "limit"), 42)
        self.assertEqual(parse_integer("", "limit", default=50), 50)
        self.assertEqual(parse_integer(None, "limit", default=50), 50)
        with self.assertRaisesRegex(ValidationError, "limit must be an integer"):
            parse_integer("abc", "limit", default=50)
        with self.assertRaisesRegex(ValidationError, "not a boolean"):
            parse_integer(True, "limit")
        with self.assertRaisesRegex(ValidationError, "between 0 and 65535"):
            parse_integer("70000", "port", minimum=0, maximum=65535)
        with self.assertRaisesRegex(ValidationError, "at least 1"):
            parse_integer(0, "limit", minimum=1)
        with self.assertRaisesRegex(ValidationError, "at most 10"):
            parse_integer(11, "limit", maximum=10)
        with self.assertRaisesRegex(ValidationError, "is required"):
            parse_integer("", "limit", allow_blank=False)

    def test_boolean_value_parses_common_forms(self):
        for raw in (True, 1, "true", "YES", "on"):
            self.assertIs(boolean_value(raw, "force"), True)
        for raw in (False, 0, "false", "no", "OFF"):
            self.assertIs(boolean_value(raw, "force"), False)
        self.assertIs(boolean_value(None, "force", default=False), False)
        with self.assertRaisesRegex(ValidationError, "must be true or false"):
            boolean_value("maybe", "force")

    def test_bounded_bytes_counts_utf8(self):
        self.assertEqual(bounded_bytes("é", "payload"), 2)
        self.assertEqual(bounded_bytes(bytearray(b"abc"), "payload"), 3)
        self.assertEqual(bounded_bytes(memoryview(b"ab"), "payload"), 2)
        with self.assertRaisesRegex(PayloadTooLargeError, "exceeds the 1 byte limit") as caught:
            bounded_bytes("é", "payload", max_bytes=1)
        self.assertEqual(caught.exception.code, "PAYLOAD_TOO_LARGE")
        with self.assertRaisesRegex(ValidationError, "at least 5 bytes"):
            bounded_bytes(b"abc", "payload", min_bytes=5)
        with self.assertRaisesRegex(ValidationError, "must be bytes, UTF-8 text"):
            bounded_bytes(123.5, "payload")
        self.assertEqual(bounded_bytes(12, "payload"), 12)

    def test_bounded_list_checks_size_and_items(self):
        self.assertEqual(bounded_list((1, 2), "ids"), [1, 2])
        self.assertEqual(bounded_list(None, "ids"), [])
        with self.assertRaisesRegex(ValidationError, "ids must be a list"):
            bounded_list("abc", "ids")
        with self.assertRaisesRegex(ValidationError, "ids must be a list"):
            bounded_list({"a": 1}, "ids")
        with self.assertRaisesRegex(ValidationError, "must not be empty"):
            bounded_list([], "ids", required=True)
        with self.assertRaisesRegex(ValidationError, "exceeds the 2-item limit"):
            bounded_list([1, 2, 3], "ids", max_items=2)
        with self.assertRaisesRegex(ValidationError, r"ids\[0\] must be a str"):
            bounded_list([1], "ids", item_type=str)
        with self.assertRaisesRegex(ValidationError, r"ids\[0\] must be an integer"):
            bounded_list([True], "ids", item_type=int)

    def test_reject_unknown_fields_reports_sorted_names(self):
        self.assertIsNone(reject_unknown_fields({"a": 1}, ("a", "b")))
        with self.assertRaisesRegex(ValidationError, "unsupported fields: b, c"):
            reject_unknown_fields({"c": 1, "b": 2, "a": 3}, ("a",))


class IdentifierTests(unittest.TestCase):
    def test_identifier_accepts_safe_tokens(self):
        for raw in ("run-1", "550e8400-e29b-41d4-a716-446655440000", "a.b_c:d"):
            self.assertEqual(identifier(raw, "id"), raw)
        self.assertEqual(identifier(None, "id", required=False), "")

    def test_identifier_rejects_unsafe_or_oversized_tokens(self):
        for raw in ("", "has space", "a/b", "a\\b", "..", "a\tb", 7):
            with self.assertRaises(InvalidIdentifierError):
                identifier(raw, "id")
        with self.assertRaisesRegex(InvalidIdentifierError, "exceeds 3 characters"):
            identifier("abcd", "id", max_length=3)
        with self.assertRaisesRegex(InvalidIdentifierError, "path separators"):
            identifier("a/b", "id")
        self.assertEqual(identifier("ABC123", "id", pattern=r"[A-Z]+\d+"), "ABC123")
        with self.assertRaises(InvalidIdentifierError):
            identifier("abc", "id", pattern=r"[A-Z]+\d+")

    def test_uuid_identifier_requires_canonical_form(self):
        generated = str(uuid.uuid4())
        self.assertEqual(uuid_identifier(generated, "id"), generated)
        self.assertEqual(
            uuid_identifier(generated.upper(), "id"), generated
        )
        self.assertEqual(uuid_identifier(uuid.UUID(generated), "id"), generated)
        self.assertEqual(uuid_identifier(None, "id", required=False), "")
        with self.assertRaisesRegex(InvalidIdentifierError, "must be a UUID"):
            uuid_identifier("not-a-uuid", "id")
        with self.assertRaisesRegex(InvalidIdentifierError, "canonical"):
            uuid_identifier(generated.replace("-", ""), "id")
        with self.assertRaisesRegex(InvalidIdentifierError, "must not be empty"):
            uuid_identifier("  ", "id")


class PathTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        # resolve(): on macOS the temp dir is /var -> /private/var.
        self.root = Path(self.temp_dir.name).resolve()
        self.allowed = self.root / "allowed"
        self.allowed.mkdir()
        self.file = self.allowed / "file.txt"
        self.file.write_text("ok", encoding="utf-8")
        self.blocked = self.root / "blocked.txt"
        self.blocked.write_text("no", encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_safe_path_returns_normalised_path(self):
        self.assertEqual(
            safe_path(self.allowed / "./file.txt", "path"), self.file
        )
        self.assertEqual(
            safe_path(self.file, "path", base=self.allowed), self.file
        )

    def test_safe_path_blocks_traversal_and_symlinks(self):
        with self.assertRaisesRegex(InvalidPathError, "must stay inside"):
            safe_path(self.blocked, "path", base=self.allowed)
        with self.assertRaisesRegex(InvalidPathError, "must stay inside"):
            safe_path(self.allowed / ".." / "blocked.txt", "path", base=self.allowed)
        link = self.allowed / "link.txt"
        link.symlink_to(self.file)
        with self.assertRaisesRegex(InvalidPathError, "symbolic link"):
            safe_path(link, "path")
        with self.assertRaisesRegex(InvalidPathError, "symbolic link"):
            safe_path(link, "path", base=self.allowed)

    def test_safe_path_enforces_existence_type_and_limits(self):
        with self.assertRaisesRegex(InvalidPathError, "must exist"):
            safe_path(self.allowed / "missing.txt", "path", must_exist=True)
        with self.assertRaisesRegex(InvalidPathError, "existing regular file"):
            safe_path(self.allowed, "path", expect_file=True)
        with self.assertRaisesRegex(InvalidPathError, "existing directory"):
            safe_path(self.file, "path", expect_file=False)
        with self.assertRaisesRegex(InvalidPathError, "must not be empty"):
            safe_path("", "path")
        with self.assertRaisesRegex(InvalidPathError, "NUL"):
            safe_path("a\x00b", "path")
        with self.assertRaisesRegex(InvalidPathError, "exceeds 3 characters"):
            safe_path("abcd", "path", max_length=3)
        with self.assertRaisesRegex(InvalidPathError, "filesystem path"):
            safe_path(123, "path")

    def test_existing_file_combines_path_and_size_rules(self):
        self.assertEqual(existing_file(self.file, "input", max_bytes=10), self.file)
        with self.assertRaisesRegex(ValidationError, "exceeds the 1 byte limit"):
            existing_file(self.file, "input", max_bytes=1)
        with self.assertRaisesRegex(InvalidPathError, "existing regular file"):
            existing_file(self.allowed, "input")
        self.assertEqual(MAX_PAYLOAD_BYTES, 10 * 1024 * 1024)


class ConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def capture_cli(self, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = main(list(arguments))
        return status, output.getvalue(), errors.getvalue()

    def test_api_query_integer_and_shared_parser_agree(self):
        with self.assertRaisesRegex(ValidationError, "limit must be an integer"):
            _query_int({"limit": ["abc"]}, "limit", 50)
        with self.assertRaisesRegex(ValidationError, "limit must be an integer"):
            parse_integer("abc", "limit", default=50)
        self.assertEqual(_query_int({"limit": ["7"]}, "limit", 50), 7)
        self.assertEqual(parse_integer("7", "limit", default=50), 7)

    def test_api_body_text_and_shared_validator_agree(self):
        with self.assertRaisesRegex(ValidationError, "name must be a string"):
            RequestHandler._text(None, {"name": 7}, "name")
        with self.assertRaisesRegex(ValidationError, "name must be a string"):
            require_string(7, "name")
        self.assertIsNone(RequestHandler._text(None, {}, "name", required=False))
        self.assertEqual(RequestHandler._text(None, {"name": " x "}, "name"), " x ")

    def test_cli_uses_shared_integer_bounds(self):
        status, _, stderr = self.capture_cli("serve", "--port", "70000")
        self.assertEqual(status, 2)
        self.assertIn("port must be between 0 and 65535", stderr)
        with self.assertRaisesRegex(ValidationError, "port must be between 0 and 65535"):
            parse_integer("70000", "port", minimum=0, maximum=65535)

    def test_cli_uses_shared_path_rules_for_archives(self):
        directory = Path(self.temp_dir.name) / "not-a-file"
        directory.mkdir()
        status, _, stderr = self.capture_cli("import", "--input", str(directory))
        self.assertEqual(status, 2)
        self.assertIn("existing regular file", stderr)

        link = Path(self.temp_dir.name) / "archive-link.json"
        link.symlink_to(directory)
        status, _, stderr = self.capture_cli("import", "--input", str(link))
        self.assertEqual(status, 2)
        self.assertIn("symbolic link", stderr)
        with self.assertRaisesRegex(InvalidPathError, "symbolic link"):
            safe_path(link, "archive input")


if __name__ == "__main__":
    unittest.main()
