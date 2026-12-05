"""Testes da correlação entre declarações de licença e textos fornecidos."""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.supply_chain import correlate_license_declarations

MIT_TEXT = """MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy.
"""

APACHE_TEXT = """Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/
"""


class CorrelateLicenseTests(unittest.TestCase):
    def test_matches_missing_and_deterministic(self):
        result = correlate_license_declarations(
            {"lib-a": "MIT", "lib-b": "MIT", "lib-c": "GPL-3.0-only"},
            {"MIT": MIT_TEXT, "Apache-2.0": APACHE_TEXT},
        )
        self.assertEqual(
            [(item["component"], item["status"]) for item in result["items"]],
            [("lib-a", "match"), ("lib-b", "match"), ("lib-c", "missing_text")],
        )
        self.assertEqual(result["counts"],
                         {"match": 2, "mismatch": 0, "missing_text": 1})
        self.assertEqual(result["problems"], ["lib-c: no text for GPL-3.0-only"])
        self.assertIn("2 match", result["summary"])
        self.assertEqual(result, correlate_license_declarations(
            {"lib-a": "MIT", "lib-b": "MIT", "lib-c": "GPL-3.0-only"},
            {"MIT": MIT_TEXT, "Apache-2.0": APACHE_TEXT},
        ))

    def test_mismatch_when_text_is_another_license(self):
        result = correlate_license_declarations(
            [{"component": "lib-d", "license": "Apache-2.0"}],
            [{"license": "Apache-2.0", "text": MIT_TEXT}],
        )
        self.assertEqual(result["items"][0]["status"], "mismatch")
        self.assertIn("MIT", result["items"][0]["recognized"])
        self.assertEqual(result["counts"]["mismatch"], 1)

    def test_rejects_bad_shapes(self):
        for declarations, texts in (
            (None, {}),
            ({"a": 1}, {}),
            ({"a": "MIT"}, None),
            ([{"component": "a"}], {}),
        ):
            with self.assertRaises(ValidationError):
                correlate_license_declarations(declarations, texts)


if __name__ == "__main__":
    unittest.main()
