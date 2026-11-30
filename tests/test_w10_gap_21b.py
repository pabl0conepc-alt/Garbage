"""W10 / wave-3 audit guards for the G-1018..G-1034 block (21b).

Static verification only: implementation, doc, test coverage, offline imports
and non-objectives. No other test module is imported or executed here.
"""

import ast
import unittest
from pathlib import Path

from garbage_intel import data_governance, deletion_audit, redaction

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "garbage_intel" / "data_governance.py"
DOC = ROOT / "docs" / "W3_21B.md"
SUITE = ROOT / "tests" / "test_w3_21b.py"

IMPLEMENTED = {
    "G-1018": (
        "require_import_justification",
        "find_sensitive_fields",
        "justification_required",
    ),
    "G-1019": ("CacheExpiryPolicy", "prune_expired_cache"),
    "G-1022": ("build_case_inventory",),
    "G-1023": ("RetentionPolicy",),
    "G-1024": ("retention_alerts", "retention_summary"),
    "G-1025": ("find_temp_files", "secure_cleanup"),
    "G-1028": ("scan_config_for_secrets",),
    "G-1029": ("SecretFinding", "preview_secret_findings"),
    "G-1030": ("LocalKeyVault", "keyring_available"),
    "G-1031": ("LocalKeyVault",),
    "G-1032": ("LocalKeyVault",),
    "G-1033": ("CredentialMetadata", "LocalKeyVault"),
    "G-1034": ("LocalKeyVault",),
}
SKIPPED = {
    "G-1020": (deletion_audit, "purge_investigation_caches"),
    "G-1021": (deletion_audit, "deletion_report"),
    "G-1026": (redaction, "sanitize_log"),
    "G-1027": (redaction, "mask_error"),
}
FORBIDDEN_MODULES = {
    "socket", "requests", "urllib.request", "http.client", "subprocess",
    "ftplib", "smtplib", "asyncio",
}
FORBIDDEN_CALLS = {
    "urlopen", "exec", "eval", "socket.socket", "requests.get", "requests.post",
    "urllib.request.urlopen", "subprocess.run", "subprocess.Popen",
}


def _tree() -> ast.Module:
    return ast.parse(MODULE.read_text(encoding="utf-8"))


class StructuralAuditTests(unittest.TestCase):
    def test_implemented_ids_and_public_symbols(self):
        source = MODULE.read_text(encoding="utf-8")
        for identifier, symbols in IMPLEMENTED.items():
            self.assertIn(identifier, source, identifier)
            for symbol in symbols:
                self.assertTrue(hasattr(data_governance, symbol), f"{identifier}: {symbol}")
                self.assertIn(symbol, data_governance.__all__, f"{identifier}: {symbol}")

    def test_skipped_ids_exist_in_their_original_modules(self):
        for identifier, (module, symbol) in SKIPPED.items():
            self.assertTrue(hasattr(module, symbol), f"{identifier}: {symbol}")
            self.assertIn(identifier, (Path(module.__file__).read_text(encoding="utf-8")))
        for name in ("test_deletion_audit.py", "test_redaction.py"):
            self.assertTrue((ROOT / "tests" / name).is_file(), name)

    def test_doc_and_suite_cover_the_block(self):
        doc = DOC.read_text(encoding="utf-8")
        suite = SUITE.read_text(encoding="utf-8")
        for number in range(1018, 1035):
            identifier = f"G-{number}"
            self.assertIn(identifier, doc, identifier)
            self.assertIn(identifier, suite, identifier)
        self.assertGreaterEqual(suite.count("def test_"), 28)
        for name in (
            "test_vendor_token_with_underscore_separator",
            "test_set_key_preserves_rotation_history",
            "test_summary_counts_all_critical_records",
            "test_expired_digest_covers_truncated_entries",
        ):
            self.assertIn(name, suite, name)

    def test_offline_no_network_or_external_process(self):
        tree = _tree()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, FORBIDDEN_MODULES, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module, FORBIDDEN_MODULES, node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)):
                call = ast.unparse(node.func)
                self.assertNotIn(call, FORBIDDEN_CALLS, call)
        top_level_imports = {
            ast.unparse(node)
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
        }
        self.assertFalse(any("keyring" in item for item in top_level_imports))

    def test_non_objectives_no_api_db_ui_or_keyring_requirement(self):
        source = MODULE.read_text(encoding="utf-8")
        for forbidden in ("from .api", "from .db", "from .intel_keys", "from .web", "CREATE TABLE"):
            self.assertNotIn(forbidden, source, forbidden)
        for duplicate in ("data_governance_21b.py", "data_governance_w3_21b.py"):
            self.assertFalse((ROOT / "garbage_intel" / duplicate).exists(), duplicate)
        self.assertIn("find_spec", source)


if __name__ == "__main__":
    unittest.main()
