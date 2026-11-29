"""Local tests for the area-21 privacy governance additions (W3-21C).

Synthetic, in-memory inputs only: no socket, no subprocess, no real document
and no person's data. Only this module is executed by the W3-21C worker.
"""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from garbage_intel import privacy_governance as pg
from garbage_intel.errors import ConflictError, PayloadTooLargeError, ValidationError
from garbage_intel.offline_guard import get_guard


def _manifest(plugin_id: str = "demo-plugin", hosts: list[str] | None = None, **overrides: object) -> dict:
    base: dict = {
        "id": plugin_id,
        "name": "Plugin demonstrativo",
        "version": "1.0",
        "description": "Exemplo sintético",
        "accepts": ["domain"],
        "outputs": [],
        "permissions": {
            "network": list(hosts or []),
            "contacts_target": False,
            "max_requests": 10,
            "timeout_seconds": 20,
            "max_output_kb": 256,
        },
    }
    base.update(overrides)
    return base


class EgressExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = get_guard()
        self.guard.reset()

    def tearDown(self) -> None:
        self.guard.reset()

    def _report(self, **overrides: object) -> dict:
        report = {
            "schema": "fake",
            "offline_mode": True,
            "generated_at": 1.0,
            "recorded": 2,
            "dropped": 1,
            "blocked_attempts": 1,
            "entries": [
                {"seq": 1, "at": 1.0, "label": "connectors", "host": "api.example.org", "purpose": "lookup", "allowed": True},
                {"seq": 2, "at": 2.0, "label": "ai\nassistant", "host": "https://user:pw@openrouter.ai/v1?api_key=abc123def", "purpose": "model list", "allowed": False},
            ],
        }
        report.update(overrides)
        return report

    def test_json_export_has_only_fixed_columns_and_sanitized_values(self) -> None:
        result = json.loads(pg.format_egress_report(self._report(), "json"))
        self.assertEqual(result["schema"], "garbage-egress-audit/1")
        self.assertTrue(result["offline_mode"])
        self.assertEqual(result["blocked_attempts"], 1)
        self.assertEqual(len(result["entries"]), 2)
        self.assertEqual(set(result["entries"][0]), set(pg._CSV_HEADER))
        self.assertEqual(result["entries"][1]["host"], "openrouter.ai")
        self.assertNotIn("abc123def", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("user:pw", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("\n", result["entries"][1]["label"])

    def test_csv_export_is_inert_and_single_line_per_event(self) -> None:
        report = self._report()
        report["entries"] = [{"seq": 1, "at": 1.0, "label": "=SUM(A1:A9)", "host": "example.org", "purpose": "@cmd", "allowed": True}]
        text = pg.format_egress_report(report, "csv")
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0], "seq,at,label,host,purpose,allowed")
        self.assertIn("'=SUM(A1:A9)", lines[1])
        self.assertIn("'@cmd", lines[1])

    def test_format_rejects_invalid_reports(self) -> None:
        with self.assertRaises(ValidationError):
            pg.format_egress_report(self._report(), "xml")
        with self.assertRaises(ValidationError):
            pg.format_egress_report({"entries": {}}, "json")
        with self.assertRaises(PayloadTooLargeError):
            with patch.object(pg, "MAX_EGRESS_ENTRIES", 1):
                pg.format_egress_report(self._report(), "json")

    def test_export_includes_refused_egress_attempts(self) -> None:
        self.guard.enable()
        try:
            with self.assertRaises(Exception):
                self.guard.assert_network_allowed("connectors")
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "blocked.json"
                pg.export_egress_log(path)
                report = json.loads(path.read_text(encoding="utf-8"))
                self.assertTrue(report["offline_mode"])
                self.assertEqual(report["blocked_attempts"], 1)
                self.assertFalse(report["entries"][0]["allowed"])
        finally:
            self.guard.disable()

    def test_export_writes_local_snapshot_and_refuses_overwrite(self) -> None:
        self.guard.egress_log("connectors", "https://example.org/path?x=1", "consulta")
        self.guard.egress_log("misp_opencti", "misp.example.org", "envio")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "egress.json"
            result = pg.export_egress_log(path)
            data = path.read_bytes()
            self.assertEqual(result["path"], str(path))
            self.assertEqual(result["bytes"], len(data))
            self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
            self.assertFalse(result["transmitted"])
            self.assertEqual(json.loads(data)["entries"][0]["host"], "example.org")
            self.assertEqual(result["entries"], 2)
            with self.assertRaises(ConflictError):
                pg.export_egress_log(path)
            pg.export_egress_log(path, overwrite=True)
            link = Path(folder) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(ValidationError):
                pg.export_egress_log(link)


class FieldSharingTests(unittest.TestCase):
    def test_policy_snapshot_is_detached(self) -> None:
        snapshot = pg.sharing_policy_snapshot()
        self.assertEqual(snapshot["default"], "none")
        self.assertEqual(snapshot["audiences"], list(pg.AUDIENCES))
        snapshot["fields"]["author"] = "public"
        self.assertEqual(pg.FIELD_AUDIENCES["author"], "none")

    def test_public_audience_keeps_only_public_fields(self) -> None:
        record = {
            "entity_type": "domain",
            "value": "example.org",
            "verification_status": "not-verified",
            "author": "operador",
            "notes": "texto interno",
            "raw": "bruto",
            "classification": "restricted",
        }
        result = pg.share_case_fields(record, "public")
        self.assertEqual(result["audience"], "public")
        self.assertEqual(set(result["shared"]), {"entity_type", "value", "verification_status"})
        self.assertTrue(any(item.endswith(":audience") for item in result["dropped"]))
        self.assertIn("author", record)

    def test_community_and_organization_audiences(self) -> None:
        record = {"notes": "ok", "raw": "interno", "email": "nao@example.org", "value": "example.org"}
        community = pg.share_case_fields(record, "community")
        self.assertEqual(set(community["shared"]), {"notes", "value"})
        organization = pg.share_case_fields(record, "organization")
        self.assertEqual(set(organization["shared"]), {"notes", "raw", "value"})

    def test_unknown_fields_and_personal_entities_fail_closed(self) -> None:
        result = pg.share_case_fields({"campo_desconhecido": "x", "value": "example.org"}, "public")
        self.assertEqual(result["shared"], {"value": "example.org"})
        self.assertIn("campo_desconhecido:audience", result["dropped"])
        personal = pg.share_case_fields(
            {"cases": [{"entity_type": "person", "value": "nome"}, {"entity_type": "domain", "value": "example.org"}]},
            "public",
        )
        self.assertEqual(len(personal["shared"]["cases"]), 1)
        self.assertTrue(any("personal-entity" in item for item in personal["dropped"]))

    def test_nested_records_are_bounded_and_original_is_untouched(self) -> None:
        record = {"cases": [{"value": "example.org", "notes": "n"}, {"value": "example.net"}]}
        original = json.dumps(record, sort_keys=True)
        result = pg.share_case_fields(record, "public")
        self.assertEqual(
            result["shared"]["cases"], [{"value": "example.org"}, {"value": "example.net"}]
        )
        self.assertTrue(all("notes:audience" in item for item in result["dropped"]))
        self.assertEqual(json.dumps(record, sort_keys=True), original)
        with self.assertRaises(ValidationError):
            pg.share_case_fields(record, "broadcast")
        with self.assertRaises(ValidationError):
            pg.share_case_fields(record, "public", policy={"value": "global"})


class DemoMetadataTests(unittest.TestCase):
    def test_strip_author_metadata_removes_labels_only(self) -> None:
        clean, removed = pg.strip_author_metadata(
            {"Author": "Pessoa Real", "created_by": "x", "value": "example.org", "nested": [{"email": "a@example.org"}]}
        )
        self.assertEqual(clean, {"value": "example.org", "nested": [{}]})
        self.assertEqual([item["kind"] for item in removed], ["author-field", "author-field", "author-field"])
        self.assertNotIn("Pessoa Real", json.dumps(removed, ensure_ascii=False))

    def test_validate_object_reports_author_and_email_without_values(self) -> None:
        result = pg.validate_demo_document(
            {"creator": "Nome da Pessoa", "notes": "contato: pessoa@example.org"}
        )
        self.assertFalse(result["ok"])
        kinds = {item["kind"] for item in result["findings"]}
        self.assertIn("author-field", kinds)
        self.assertIn("email-address", kinds)
        rendered = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("Nome da Pessoa", rendered)
        self.assertNotIn("pessoa@example.org", rendered)

    def test_validate_json_and_plain_text(self) -> None:
        json_result = pg.validate_demo_document('{"last_modified_by": "alguem", "value": "ok"}')
        self.assertFalse(json_result["ok"])
        self.assertEqual(json_result["findings"][0]["kind"], "author-field")
        text_result = pg.validate_demo_document("Relatório\nAuthor: Fulano\n")
        self.assertFalse(text_result["ok"])
        self.assertIn("author-text", {item["kind"] for item in text_result["findings"]})
        self.assertNotIn("Fulano", json.dumps(text_result, ensure_ascii=False))

    def test_validate_zip_inspects_standard_metadata_members(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Ana</dc:creator></cp:coreProperties>")
            archive.writestr("content.txt", "Exemplo sem autoria")
        result = pg.validate_demo_document(buffer.getvalue())
        self.assertFalse(result["ok"])
        self.assertEqual(result["format"], "archive")
        self.assertTrue(any(item["where"] == "docProps/core.xml" for item in result["findings"]))
        self.assertNotIn("Ana", json.dumps(result, ensure_ascii=False))

    def test_clean_object_and_truncated_archive(self) -> None:
        self.assertTrue(pg.validate_demo_document({"value": "example.org", "notes": "sintético"})["ok"])
        broken = pg.validate_demo_document(b"PK\x03\x04truncated")
        self.assertFalse(broken["ok"])
        self.assertIn("invalid-archive", {item["kind"] for item in broken["findings"]})
        with self.assertRaises(ValidationError):
            pg.validate_demo_document(42)


class SyntheticDemoTests(unittest.TestCase):
    def test_dataset_is_deterministic_and_bounded(self) -> None:
        first = pg.synthetic_demo_dataset(seed=42, cases=2)
        second = pg.synthetic_demo_dataset(seed=42, cases=2)
        self.assertEqual(first, second)
        self.assertNotEqual(first, pg.synthetic_demo_dataset(seed=43, cases=2))
        self.assertTrue(first["synthetic"])
        self.assertTrue(first["document_check"]["ok"])
        self.assertEqual(len(first["cases"]), 2)
        self.assertEqual(first["seed"], 42)
        with self.assertRaises(ValidationError):
            pg.synthetic_demo_dataset(seed=-1)
        with self.assertRaises(ValidationError):
            pg.synthetic_demo_dataset(cases=0)

    def test_dataset_uses_only_reserved_inert_values(self) -> None:
        dataset = pg.synthetic_demo_dataset(seed=7, cases=3)
        payload = json.dumps(dataset, ensure_ascii=False)
        self.assertTrue(all(item["value"].endswith(".example") for item in dataset["cases"]))
        prefixes = ("192.0.2.", "198.51.100.", "203.0.113.")
        self.assertTrue(all(item["identifier"].startswith(prefixes) for item in dataset["cases"]))
        self.assertNotIn("@", payload)
        self.assertNotIn("Author:", payload)
        markdown = pg.render_demo_markdown(dataset)
        self.assertIn("# Relatório demonstrativo", markdown)
        self.assertEqual(pg.validate_demo_document(markdown)["format"], "text")
        with self.assertRaises(ValidationError):
            pg.render_demo_markdown({"synthetic": False})


class TelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_usage()

    def tearDown(self) -> None:
        pg.reset_usage()

    def test_disabled_by_default_and_no_recording(self) -> None:
        self.assertFalse(pg.local_telemetry_enabled())
        pg.record_usage("connector-run", "ok")
        pg.record_usage_event({"feature": "ui-action", "outcome": "ok", "value": "segredo"})
        report = pg.usage_report()
        self.assertEqual(report["total"], 0)
        self.assertEqual(report["recorded"], 0)
        self.assertFalse(report["transmitted"])

    def test_opt_in_counts_locally_without_case_content(self) -> None:
        pg.enable_local_telemetry()
        pg.record_usage("connector-run", "ok")
        pg.record_usage("connector-run", "error")
        pg.record_usage_event({"feature": "ui-action", "outcome": "blocked", "query": "dado confidencial"})
        report = pg.usage_report()
        self.assertTrue(report["enabled"])
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["by_feature"], {"connector-run": 2, "ui-action": 1})
        self.assertEqual(report["by_outcome"], {"blocked": 1, "error": 1, "ok": 1})
        self.assertEqual(report["content_fields_stored"], [])
        self.assertNotIn("dado confidencial", json.dumps(report, ensure_ascii=False))
        pg.disable_local_telemetry()
        self.assertFalse(pg.local_telemetry_enabled())

    def test_aggregate_usage_ignores_unknown_keys_and_invalid_events(self) -> None:
        result = pg.aggregate_usage(
            [
                {"feature": "export", "outcome": "ok", "at": 1_700_000_000, "notes": "segredo"},
                {"feature": "bogus", "outcome": "ok"},
                "not an event",
            ]
        )
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["dropped"], 2)
        self.assertEqual(result["by_feature"], {"export": 1})
        self.assertEqual(result["by_day"], {"2023-11-14": 1})
        self.assertNotIn("segredo", json.dumps(result))
        with self.assertRaises(ValidationError):
            pg.aggregate_usage({"feature": "export"})


class PluginPrivacyTests(unittest.TestCase):
    def test_low_risk_manifest(self) -> None:
        result = pg.assess_plugin_privacy(_manifest())
        self.assertEqual(result["risk"], "low")
        self.assertEqual(result["reasons"], [])
        self.assertFalse(result["needs_network_review"])

    def test_high_risk_reasons_are_fixed_labels(self) -> None:
        manifest = _manifest(
            hosts=["a.example", "b.example", "c.example", "d.example"],
            accepts=["person"],
            outputs=[{"result_type": "profile-hit", "entity_type": "profile"}],
            permissions={
                "network": ["a.example", "b.example", "c.example", "d.example"],
                "contacts_target": True,
                "files": {"read": ["*"]},
                "max_requests": 50,
                "timeout_seconds": 60,
                "max_output_kb": 1024,
            },
        )
        result = pg.assess_plugin_privacy(manifest)
        self.assertEqual(result["risk"], "high")
        for reason in (
            "network-hosts", "many-network-hosts", "contacts-target", "file-permissions",
            "personal-inputs", "personal-outputs", "high-request-budget", "long-run", "large-output",
        ):
            self.assertIn(reason, result["reasons"])
        self.assertTrue(result["needs_network_review"])
        self.assertNotIn("Pessoa", result["summary"])

    def test_invalid_manifest_and_scope_binding(self) -> None:
        with self.assertRaises(ValidationError):
            pg.assess_plugin_privacy({"id": "Bad ID"})
        with self.assertRaises(ValidationError):
            pg.assess_plugin_privacy({"id": "ok-id", "permissions": []})
        self.assertNotEqual(
            pg._scope_digest(_manifest(hosts=["a.example"])),
            pg._scope_digest(_manifest(hosts=["b.example"])),
        )


class PluginReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_reviews()

    def tearDown(self) -> None:
        pg.reset_reviews()

    def test_review_requires_file_acknowledgement(self) -> None:
        with self.assertRaises(pg.PrivacyReviewError) as caught:
            pg.review_plugin(_manifest())
        self.assertEqual(caught.exception.missing, ["file-permissions"])
        self.assertEqual(caught.exception.code, "PRIVACY_REVIEW_REQUIRED")

    def test_review_requires_network_acknowledgement(self) -> None:
        with self.assertRaises(pg.PrivacyReviewError) as caught:
            pg.review_plugin(_manifest(hosts=["api.example"]), files_approved=True)
        self.assertEqual(caught.exception.missing, ["network-permissions"])

    def test_review_then_activation_gate(self) -> None:
        manifest = _manifest(hosts=["api.example"])
        with self.assertRaises(pg.PrivacyReviewError):
            pg.assert_activation_allowed(manifest)
        record = pg.review_plugin(manifest, network_approved=True, files_approved=True)
        self.assertTrue(record["approved"])
        self.assertTrue(record["assessment"]["needs_network_review"])
        gate = pg.assert_activation_allowed(manifest)
        self.assertTrue(gate["allowed"])
        self.assertEqual(gate["missing"], [])
        self.assertEqual(gate["risk"], record["risk"])

    def test_changed_permissions_block_activation(self) -> None:
        manifest = _manifest(hosts=["api.example"])
        pg.review_plugin(manifest, network_approved=True, files_approved=True)
        changed = _manifest(hosts=["other.example"])
        gate = pg.activation_gate(changed)
        self.assertFalse(gate["allowed"])
        self.assertIn("permissions-changed", gate["missing"])
        with self.assertRaises(pg.PrivacyReviewError):
            pg.assert_activation_allowed(changed)


class JurisdictionTests(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_jurisdictions()

    def tearDown(self) -> None:
        pg.reset_jurisdictions()

    def test_default_is_information_not_advice(self) -> None:
        report = pg.jurisdiction_limits("br")
        self.assertFalse(report["is_legal_advice"])
        self.assertEqual(report["disclaimer"], pg.LEGAL_DISCLAIMER)
        self.assertEqual(report["configured"], [])
        self.assertEqual(report["limits"], {})
        self.assertIn("aconselhamento jurídico", pg.legal_disclaimer())

    def test_operator_configured_notes_are_local_and_bounded(self) -> None:
        saved = pg.configure_jurisdiction_limits(
            "pt-br", retention="Nota do operador", personal_data="Regra interna"
        )
        self.assertEqual(saved["configured"], ["personal_data", "retention"])
        self.assertEqual(pg.jurisdiction_limits("pt-br")["limits"]["retention"], "Nota do operador")
        self.assertEqual(pg.configured_jurisdictions(), ["pt-br"])
        pg.configure_jurisdiction_limits("pt-br", retention="")
        self.assertNotIn("retention", pg.jurisdiction_limits("pt-br")["limits"])
        with self.assertRaises(ValidationError):
            pg.configure_jurisdiction_limits("br", bizarre="x")
        with self.assertRaises(ValidationError):
            pg.jurisdiction_limits("Estados Unidos")
        long_note = pg.configure_jurisdiction_limits(
            "br", retention="x" * (pg.MAX_LEGAL_TEXT + 1)
        )["limits"]["retention"]
        self.assertEqual(len(long_note), pg.MAX_LEGAL_TEXT)


if __name__ == "__main__":
    unittest.main()
