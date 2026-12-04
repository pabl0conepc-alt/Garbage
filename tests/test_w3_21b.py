"""Wave 3 / w3-21b: local data-governance controls (catalogue G-1018..G-1034).

Only this module is run for the worktree. Existing coverage for G-1020, G-1021,
G-1026, G-1027 and G-1035..G-1037 is intentionally not duplicated here.
"""

import base64
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from garbage_intel.data_governance import (
    CacheExpiryPolicy,
    LocalKeyVault,
    RetentionPolicy,
    VaultAuthError,
    VaultIntegrityError,
    VaultLockedError,
    build_case_inventory,
    find_sensitive_fields,
    find_temp_files,
    justification_required,
    keyring_available,
    preview_secret_findings,
    prune_expired_cache,
    require_import_justification,
    retention_alerts,
    retention_summary,
    scan_config_for_secrets,
    secure_cleanup,
)
from garbage_intel.errors import ValidationError

FIXED = datetime(2026, 1, 1, tzinfo=timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat()


class ImportJustificationTests(unittest.TestCase):
    """G-1018."""

    def test_plain_dataset_needs_no_justification(self):
        dataset = {"contador": 7, "estado": "ativo"}
        self.assertFalse(justification_required(dataset))
        decision = require_import_justification(dataset, now=FIXED)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.sensitive_fields, ())
        self.assertEqual(decision.reason, "no_sensitive_fields")

    def test_sensitive_field_requires_justification(self):
        dataset = {"cpf": "529.982.247-25", "descricao": "ok"}
        self.assertTrue(justification_required(dataset))
        with self.assertRaises(ValidationError) as blank:
            require_import_justification(dataset, "   ", now=FIXED)
        self.assertEqual(blank.exception.field, "justification")
        with self.assertRaises(ValidationError) as short:
            require_import_justification(dataset, "curto", min_length=20, now=FIXED)
        self.assertEqual(short.exception.field, "justification")

        reason = "Importação autorizada pelo caso 123 para auditoria interna."
        decision = require_import_justification(dataset, reason, now=FIXED)
        self.assertTrue(decision.allowed)
        self.assertTrue(any("cpf" in label for label in decision.sensitive_fields))
        payload = str(decision.as_dict())
        self.assertNotIn("529.982.247-25", payload)
        self.assertIn(reason, payload)
        self.assertEqual(decision.justified_at, "2026-01-01T00:00:00Z")

    def test_sensitive_value_is_detected_without_enrichment(self):
        dataset = {"registro": "analista@organizacao.example"}
        fields = find_sensitive_fields(dataset)
        self.assertTrue(any("email" in label for label in fields))
        self.assertNotIn("analista@", str(fields))

    def test_invalid_dataset_is_rejected(self):
        with self.assertRaises(ValidationError):
            find_sensitive_fields("not a mapping")


class CacheExpiryTests(unittest.TestCase):
    """G-1019."""

    def setUp(self):
        self.policy = CacheExpiryPolicy(
            default_ttl=100,
            by_type={"intel": 1000},
            by_purpose={"sensitivity_scan": 10},
        )

    def test_ttl_precedence(self):
        self.assertEqual(self.policy.ttl_for("intel"), 1000)
        self.assertEqual(self.policy.ttl_for("intel", "sensitivity_scan"), 10)
        self.assertEqual(self.policy.ttl_for("unknown"), 100)

    def test_deadline_and_expiry(self):
        deadline = self.policy.deadline(FIXED, "intel")
        self.assertEqual(deadline, FIXED + timedelta(seconds=1000))
        self.assertFalse(self.policy.is_expired(FIXED, "intel", now=FIXED))
        self.assertTrue(self.policy.is_expired(FIXED, "intel", now=deadline))
        self.assertTrue(
            self.policy.is_expired(FIXED, "export", "sensitivity_scan", now=FIXED + timedelta(seconds=11))
        )

    def test_prune_returns_keys_and_hash_only(self):
        entries = {
            "fresh": {"data_type": "intel", "created_at": iso(FIXED), "payload": "public"},
            "stale": {
                "data_type": "intel",
                "created_at": iso(FIXED - timedelta(seconds=2000)),
                "payload": "raw-payload",
            },
            "scan": {
                "data_type": "export",
                "purpose": "sensitivity_scan",
                "created_at": iso(FIXED - timedelta(seconds=20)),
            },
        }
        result = prune_expired_cache(entries, self.policy, now=FIXED)
        self.assertEqual(result.evaluated, 3)
        self.assertEqual(result.kept, ("fresh",))
        self.assertEqual(result.expired, ("scan", "stale"))
        self.assertEqual(len(result.expired_digest), 64)
        self.assertNotIn("raw-payload", str(result.as_dict()))
        self.assertEqual(entries["stale"]["payload"], "raw-payload")

    def test_invalid_policy_and_entry(self):
        with self.assertRaises(ValidationError):
            CacheExpiryPolicy(default_ttl=0)
        with self.assertRaises(ValidationError):
            prune_expired_cache({"bad": {"data_type": "intel"}}, self.policy, now=FIXED)


class CaseInventoryTests(unittest.TestCase):
    """G-1022."""

    def test_inventory_has_counts_sizes_and_digest(self):
        report = build_case_inventory(
            "case-1",
            {
                "evidencias": [{"id": 1, "nome": "a"}, {"id": 2, "nome": "b"}],
                "notas": [{"id": "n1", "texto": "x"}],
            },
            now=FIXED,
        )
        self.assertEqual(report.records_total, 3)
        self.assertEqual(report.bytes_total, sum(section.bytes for section in report.sections))
        self.assertEqual([section.name for section in report.sections], ["evidencias", "notas"])
        self.assertEqual(len(report.digest), 64)
        self.assertEqual(report.generated_at, "2026-01-01T00:00:00Z")
        self.assertEqual(report.as_dict()["sections"][0]["sha256"], report.sections[0].sha256)

    def test_changing_a_record_changes_the_digest(self):
        first = build_case_inventory("case-1", {"notas": [{"texto": "a"}]}, now=FIXED)
        second = build_case_inventory("case-1", {"notas": [{"texto": "b"}]}, now=FIXED)
        self.assertNotEqual(first.digest, second.digest)

    def test_invalid_sections_are_rejected(self):
        with self.assertRaises(ValidationError):
            build_case_inventory("case-1", {"notas": "texto"}, now=FIXED)


class RetentionTests(unittest.TestCase):
    """G-1023 and G-1024."""

    def setUp(self):
        self.policy = RetentionPolicy(logs_days=1, evidence_days=10, derived_days=2)
        self.records = [
            {"id": "a", "kind": "logs", "created_at": iso(FIXED - timedelta(days=3))},
            {"id": "b", "kind": "evidence", "created_at": iso(FIXED - timedelta(days=5))},
            {"id": "c", "kind": "derived", "created_at": iso(FIXED - timedelta(days=3))},
        ]

    def test_distinct_deadlines(self):
        self.assertEqual(self.policy.days_for("logs"), 1)
        self.assertEqual(self.policy.days_for("evidence"), 10)
        self.assertEqual(self.policy.days_for("derived"), 2)
        self.assertEqual(self.policy.deadline_for("logs", FIXED), FIXED + timedelta(days=1))
        with self.assertRaises(ValidationError):
            self.policy.days_for("unknown")

    def test_alerts_only_for_overdue_data(self):
        alerts = retention_alerts(iter(self.records), self.policy, now=FIXED)
        self.assertEqual([alert.id for alert in alerts], ["a", "c"])
        self.assertEqual(alerts[0].severity, "critical")
        self.assertEqual(alerts[0].overdue_days, 2)
        self.assertEqual(alerts[1].severity, "overdue")
        self.assertEqual(alerts[1].overdue_days, 1)
        self.assertEqual(alerts[0].as_dict()["kind"], "logs")

    def test_summary_accepts_a_generator(self):
        summary = retention_summary(iter(self.records), self.policy, now=FIXED)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["kinds"]["evidence"], 1)
        self.assertEqual(summary["overdue"], 2)
        self.assertEqual(summary["critical"], 1)

    def test_invalid_record_is_rejected(self):
        with self.assertRaises(ValidationError):
            retention_alerts([{"id": "x", "kind": "nope", "created_at": iso(FIXED)}], now=FIXED)


class SecureCleanupTests(unittest.TestCase):
    """G-1025."""

    def test_candidate_listing_and_selective_cleanup(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            root = Path(first).resolve()  # macOS: /var -> /private/var
            target = root / "parse.tmp"
            target.write_bytes(b"conteudo sensivel temporario")
            keep = root / "keep.txt"
            keep.write_bytes(b"original")
            link = root / "link.tmp"
            link.symlink_to(target)
            old = root / "old.part"
            old.write_bytes(b"old")
            os.utime(old, (FIXED.timestamp() - 10_000,) * 2)
            outside = Path(second).resolve() / "outside.tmp"
            outside.write_bytes(b"fora do escopo")

            candidates = find_temp_files(root)
            self.assertIn(target, candidates)
            self.assertIn(old, candidates)
            self.assertNotIn(link, candidates)
            self.assertNotIn(keep, candidates)
            self.assertNotIn(target, find_temp_files(root, older_than_seconds=86_400))

            report = secure_cleanup(
                [target, link, outside, root / "missing.tmp"], root=root, passes=2
            )
            self.assertEqual(report.removed, (str(target),))
            self.assertEqual(report.passes, 2)
            self.assertFalse(target.exists())
            self.assertTrue(keep.exists())
            self.assertTrue(link.is_symlink())
            self.assertTrue(outside.exists())
            skipped = dict(report.skipped)
            self.assertEqual(skipped[str(link)], "symlink")
            self.assertEqual(skipped[str(outside)], "outside_root")
            self.assertEqual(skipped[str(root / "missing.tmp")], "not_a_file")
            self.assertEqual(report.as_dict()["removed"], [str(target)])

    def test_root_is_optional_and_limits_are_enforced(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "raw.tmp"
            target.write_bytes(b"x")
            self.assertEqual(secure_cleanup([target]).removed, (str(target),))
            with self.assertRaises(ValidationError):
                secure_cleanup([target], passes=0)
            with self.assertRaises(ValidationError):
                find_temp_files(Path(temp) / "missing")


class SecretScannerTests(unittest.TestCase):
    """G-1028 and G-1029."""

    TEXT = (
        "# configuracao importada\n"
        'api_key = "sk-live-9f8e7d6c5b4a3210"\n'
        "AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\n"
        "database = postgres://user:Pa55w0rdHere@db.local/app\n"
        "token = ${MY_TOKEN}\n"
    )

    def test_scanner_finds_kinds_and_positions(self):
        findings = scan_config_for_secrets(self.TEXT)
        kinds = {finding.kind for finding in findings}
        self.assertIn("vendor_token", kinds)
        self.assertIn("aws_access_key", kinds)
        self.assertIn("url_password", kinds)
        self.assertNotIn("credential_assignment", {f.kind for f in findings if f.label == "token"})
        assignment = next(f for f in findings if f.kind == "credential_assignment")
        self.assertEqual(assignment.line, 2)
        self.assertEqual(assignment.column, 12)
        self.assertEqual(assignment.length, len("sk-live-9f8e7d6c5b4a3210"))
        self.assertEqual([f.offset for f in findings], sorted(f.offset for f in findings))

    def test_preview_hides_value_until_authorized(self):
        text = 'api_key = "sk-live-9f8e7d6c5b4a3210"'
        finding = scan_config_for_secrets(text)[0]
        self.assertNotIn("sk-live", repr(finding))
        self.assertNotIn("sk-live", str(finding))
        hidden = preview_secret_findings([finding])[0]
        self.assertIn("sk-live", text)
        self.assertEqual(hidden["value"], finding.masked())
        self.assertIn("credential_assignment@", hidden["value"])
        self.assertFalse(hidden["authorized"])
        revealed = preview_secret_findings([finding], authorized=True)[0]
        self.assertTrue(revealed["authorized"])
        self.assertEqual(revealed["value"], "sk-live-9f8e7d6c5b4a3210")
        self.assertNotIn("sk-live", finding.fingerprint)

    def test_file_mapping_and_placeholder_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.ini"
            path.write_text('api_key = "aRealSecretValue123!"', encoding="utf-8")
            self.assertTrue(scan_config_for_secrets(path))
            self.assertTrue(scan_config_for_secrets({"api_key": "aRealSecretValue123!"}))
        self.assertEqual(scan_config_for_secrets('password = "changeme"'), ())
        self.assertEqual(scan_config_for_secrets("porta = 8080"), ())
        with self.assertRaises(ValidationError):
            scan_config_for_secrets("x" * 100, max_bytes=10)

    def test_private_key_block_is_found(self):
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        findings = scan_config_for_secrets(pem)
        self.assertEqual(findings[0].kind, "private_key")
        self.assertTrue(findings[0].truncated is False)


class LocalVaultTests(unittest.TestCase):
    """G-1030, G-1031, G-1032, G-1033 and G-1034."""

    PASSWORD = "MasterPass123!"
    SECRET = "sk-live-secret-1234567890"

    def test_lifecycle_metadata_rotation_and_clear(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "nested" / "vault.json"
            vault = LocalKeyVault(path)
            self.assertFalse(vault.exists())
            self.assertIsInstance(keyring_available(), bool)
            with self.assertRaises(VaultLockedError):
                vault.set_key("virustotal", self.SECRET)

            self.assertIsInstance(vault.initialize(self.PASSWORD), bool)
            self.assertTrue(vault.exists())
            self.assertTrue(vault.is_unlocked())
            if os.name == "posix":
                # Windows has no POSIX mode bits: the vault still restricts the
                # path, but st_mode cannot express 0o600 there.
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(self.PASSWORD, path.read_text(encoding="utf-8"))

            meta = vault.set_key("virustotal", self.SECRET, note="operação")
            self.assertEqual(meta.created_at, meta.updated_at)
            self.assertNotIn(self.SECRET, str(meta.as_dict()))
            self.assertEqual(vault.get_key("virustotal"), self.SECRET)
            self.assertNotIn(self.SECRET, path.read_text(encoding="utf-8"))

            credentials = vault.list_credentials()
            self.assertEqual(len(credentials), 1)
            self.assertEqual(credentials[0].provider, "virustotal")
            self.assertEqual(credentials[0].fingerprint, meta.fingerprint)
            self.assertEqual(credentials[0].created_at, meta.created_at)
            self.assertEqual(credentials[0].note, "operação")

            vault.lock()
            self.assertFalse(vault.is_unlocked())
            with self.assertRaises(VaultLockedError):
                vault.get_key("virustotal")

            other = LocalKeyVault(path)
            with self.assertRaises(VaultAuthError):
                other.unlock("WrongPassword123")
            self.assertIsInstance(other.unlock(self.PASSWORD, use_keyring=True), bool)
            self.assertEqual(other.get_key("virustotal"), self.SECRET)

            rotated = other.rotate_key("virustotal", "sk-live-new-secret-9876543210")
            self.assertEqual(rotated.previous_fingerprint, meta.fingerprint)
            self.assertEqual(rotated.rotation_count, 1)
            self.assertIn("Revogue", rotated.guidance)
            self.assertEqual(other.get_key("virustotal"), "sk-live-new-secret-9876543210")
            self.assertEqual(other.list_credentials()[0].rotation_count, 1)
            with self.assertRaises(ValidationError):
                other.rotate_key("virustotal", "sk-live-new-secret-9876543210")

            cleared = other.delete_all_credentials()
            self.assertEqual(cleared.count, 1)
            self.assertEqual(cleared.removed, ("virustotal",))
            self.assertEqual(len(cleared.digest), 64)
            self.assertEqual(other.list_credentials(), ())
            self.assertFalse(other.delete_key("virustotal"))

    def test_tampered_entry_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "vault.json"
            vault = LocalKeyVault(path)
            vault.initialize(self.PASSWORD)
            vault.set_key("otx", self.SECRET)
            vault.lock()

            data = json.loads(path.read_text(encoding="utf-8"))
            data["entries"]["otx"]["ciphertext"] = base64.b64encode(b"tampered").decode("ascii")
            path.write_text(json.dumps(data), encoding="utf-8")

            vault.unlock(self.PASSWORD)
            with self.assertRaises(VaultIntegrityError):
                vault.get_key("otx")

    def test_input_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "vault.json"
            vault = LocalKeyVault(path)
            with self.assertRaises(ValidationError):
                vault.initialize("short")
            vault.initialize(self.PASSWORD)
            with self.assertRaises(ValidationError):
                vault.set_key("provider com espaço", self.SECRET)
            with self.assertRaises(ValidationError):
                vault.set_key("otx", "")
            with self.assertRaises(ValidationError):
                vault.unlock(None)


class GapClosureTests(unittest.TestCase):
    """Regressions for the W10 audit of G-1018..G-1034."""

    PASSWORD = LocalVaultTests.PASSWORD

    def test_vendor_token_with_underscore_separator(self):
        # G-1028: GitHub/Stripe-style tokens use '_', not only '-'.
        bare = scan_config_for_secrets("ghp_abcdefghijklmnopqrstuvwxyz1234")
        self.assertEqual([finding.kind for finding in bare], ["vendor_token"])
        self.assertEqual(bare[0].label, "")
        stripe = scan_config_for_secrets("sk_live_9f8e7d6c5b4a3210fedcba")
        self.assertEqual([finding.kind for finding in stripe], ["vendor_token"])
        self.assertNotIn("ghp_abcdefgh", repr(bare[0]))
        self.assertNotIn("ghp_abcdefgh", preview_secret_findings(bare)[0]["value"])

    def test_set_key_preserves_rotation_history(self):
        # G-1033: replacing a value must not erase creation/rotation metadata.
        with tempfile.TemporaryDirectory() as temp:
            vault = LocalKeyVault(Path(temp) / "vault.json")
            vault.initialize(self.PASSWORD)
            created = vault.set_key("virustotal", "sk-live-aaaabbbbccccdddd")
            vault.rotate_key("virustotal", "sk-live-1111222233334444")
            replaced = vault.set_key("virustotal", "sk-live-5555666677778888")
            self.assertEqual(replaced.created_at, created.created_at)
            self.assertEqual(replaced.rotation_count, 1)
            self.assertIsNotNone(replaced.rotated_at)
            self.assertEqual(replaced.previous_fingerprint, created.fingerprint)
            listed = vault.list_credentials()[0]
            self.assertEqual(listed.rotation_count, 1)
            self.assertNotIn("sk-live-5555", str(listed.as_dict()))

    def test_summary_counts_all_critical_records(self):
        # G-1024: the summary limit is not the retention_alerts result limit.
        records = [
            {
                "id": f"r{index:04d}",
                "kind": "logs",
                "created_at": iso(FIXED - timedelta(days=100)),
            }
            for index in range(600)
        ]
        policy = RetentionPolicy(logs_days=1)
        summary = retention_summary(records, policy, now=FIXED)
        self.assertEqual(summary["overdue"], 600)
        self.assertEqual(summary["critical"], 600)
        self.assertEqual(len(retention_alerts(records, policy, now=FIXED)), 500)

    def test_expired_digest_covers_truncated_entries(self):
        # G-1019: truncation must not change the proof digest.
        entries = {
            f"k{index:03d}": {
                "data_type": "intel",
                "created_at": iso(FIXED - timedelta(days=2)),
                "payload": "raw-payload",
            }
            for index in range(5)
        }
        policy = CacheExpiryPolicy(default_ttl=10)
        full = prune_expired_cache(entries, policy, now=FIXED, limit=5)
        clipped = prune_expired_cache(entries, policy, now=FIXED, limit=2)
        self.assertFalse(full.truncated)
        self.assertTrue(clipped.truncated)
        self.assertEqual(len(clipped.expired), 2)
        self.assertEqual(clipped.expired_digest, full.expired_digest)
        self.assertNotIn("raw-payload", str(clipped.as_dict()))


if __name__ == "__main__":
    unittest.main()
